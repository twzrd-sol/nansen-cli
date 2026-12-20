// Optional local authorization budget. This path never calls TWZRD preflight.
import { randomUUID } from 'node:crypto';
import { open, realpath } from 'node:fs/promises';
import { constants } from 'node:fs';
import { isAbsolute } from 'node:path';

const DAY = 86400000;
const SCOPE = 'nansen:x402:auto:v1';
const refuse = reason => ({ ok: false, reason: 'Refusing to auto-pay: ' + reason + '. No signature was produced.' });

export async function authorizeSharedAttempt(decision) {
  const path = process.env.NANSEN_X402_LEDGER;
  const limit = process.env.NANSEN_X402_24H_MAX_AMOUNT;
  const parts = /^(\d{1,16})(?:\.(\d{1,6}))?$/.exec(limit ?? '');
  if (!path || !isAbsolute(path) || !parts || typeof decision.amountMicroUsd !== 'string' ||
      !/^\d+$/.test(decision.amountMicroUsd)) {
    return refuse('check NANSEN_X402_LEDGER, NANSEN_X402_24H_MAX_AMOUNT and the payment amount');
  }
  const cap = BigInt(parts[1]) * 1000000n + BigInt((parts[2] ?? '').padEnd(6, '0'));
  const amount = BigInt(decision.amountMicroUsd);
  try {
    // Require an operator-provisioned file. A missing budget must never reset spend.
    if (await realpath(path) !== path) return refuse('use a canonical local budget path');
    const file = await open(path, constants.O_RDWR | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const stat = await file.stat();
      if (!stat.isFile() || stat.nlink !== 1 || (stat.mode & 0o077) ||
          !process.getuid || stat.uid !== process.getuid()) return refuse('use a private owner-only budget file');
      const { createFileSpendLedger } = await import('twzrd-x402-gate');
      const ledger = createFileSpendLedger(path);
      const id = 'attempt-' + randomUUID();
      if (!await ledger.reserveAsync(SCOPE, amount, id, cap, DAY, Date.now())) {
        return refuse('shared 24-hour authorization cap exceeded');
      }
      // Charge the authorization before handing control to any signer. An attempt
      // is not a settlement. Never reclaim it on an ambiguous signer outcome.
      if (!await ledger.commitAsync(id)) return refuse('budget reservation lost');
      await file.sync();
      return { ok: true, id };
    } finally {
      await file.close();
    }
  } catch {
    return refuse('shared budget unavailable. Check the ledger and twzrd-x402-gate@0.31.0');
  }
}
