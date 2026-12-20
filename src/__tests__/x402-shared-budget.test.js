import { it, expect, vi, beforeEach, afterEach, describe } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync, readFileSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

vi.mock('../wallet.js', () => ({ getWalletConfig: () => ({}) }));
const { signWithSessionCharge, resetSessionSpendForTests } = await import('../x402-policy.js');
const amount = { amountMicroUsd: '30000', symbol: 'USDC' };
let dir, path, sign;

beforeEach(() => {
  resetSessionSpendForTests();
  dir = realpathSync(mkdtempSync(join(tmpdir(), 'nansen-budget-')));
  path = join(dir, 'budget.jsonl');
  writeFileSync(path, '', { mode: 0o600 });
  vi.stubEnv('NANSEN_X402_LEDGER', path);
  vi.stubEnv('NANSEN_X402_24H_MAX_AMOUNT', '0.05');
  vi.stubEnv('NANSEN_X402_SESSION_MAX_AMOUNT', '0.05');
  sign = vi.fn(() => 'mock');
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  resetSessionSpendForTests();
  rmSync(dir, { recursive: true, force: true });
});

it('keeps the normal path independent of the optional peer', async () => {
  vi.stubEnv('NANSEN_X402_24H_MAX_AMOUNT', undefined);
  vi.stubEnv('NANSEN_X402_LEDGER', undefined);
  expect((await signWithSessionCharge(amount, sign)).value).toBe('mock');
  expect(readFileSync(path, 'utf8')).toBe('');
});

it.each(['', '0.0000001', 'unlimited', '-1', undefined])('refuses bad or partial budget %s', async limit => {
  vi.stubEnv('NANSEN_X402_24H_MAX_AMOUNT', limit);
  expect((await signWithSessionCharge(amount, sign)).ok).toBe(false);
  expect(sign).not.toHaveBeenCalled();
});

it('refuses a missing file instead of silently resetting', async () => {
  rmSync(path);
  expect((await signWithSessionCharge(amount, sign)).ok).toBe(false);
  expect(sign).not.toHaveBeenCalled();
});

it('honors the session cap first', async () => {
  vi.stubEnv('NANSEN_X402_SESSION_MAX_AMOUNT', '0.01');
  expect((await signWithSessionCharge(amount, sign)).ok).toBe(false);
  expect(readFileSync(path, 'utf8')).toBe('');
  expect(sign).not.toHaveBeenCalled();
});

describe.runIf(process.env.TEST_TWZRD_LEDGER === '1')('installed optional ledger', () => {
  it('authorizes before signing, retains the charge after release and refunds denied session reservations', async () => {
    const result = await signWithSessionCharge(amount, () => {
      expect(readFileSync(path, 'utf8')).toContain('"type":"commit"');
      return sign();
    });
    expect(result.ok).toBe(true);
    expect(readFileSync(path, 'utf8')).toContain(result.authorizationId);
    result.release();
    expect((await signWithSessionCharge(amount, sign)).ok).toBe(false);
    expect((await signWithSessionCharge({ amountMicroUsd: '20000' }, sign)).ok).toBe(true);
    expect(sign).toHaveBeenCalledTimes(2);
  });
  it('keeps ambiguous signer attempts charged', async () => {
    await expect(signWithSessionCharge(amount, () => { throw Error('ambiguous'); })).rejects.toThrow('ambiguous');
    expect((await signWithSessionCharge(amount, sign)).ok).toBe(false);
    expect(sign).not.toHaveBeenCalled();
  });
  it('restores the allowance after the rolling window', async () => {
    const first = await signWithSessionCharge(amount, sign);
    expect(first.ok).toBe(true);
    first.release();
    const now = Date.now();
    const clock = vi.spyOn(Date, 'now').mockReturnValue(now + 86300000);
    expect((await signWithSessionCharge(amount, sign)).ok).toBe(false);
    clock.mockReturnValue(now + 86401000);
    expect((await signWithSessionCharge(amount, sign)).ok).toBe(true);
    expect(sign).toHaveBeenCalledTimes(2);
  });
  it('refuses corrupt history', async () => {
    writeFileSync(path, 'bad row\n');
    expect((await signWithSessionCharge(amount, sign)).ok).toBe(false);
    expect(sign).not.toHaveBeenCalled();
  });
  it('enforces one cap across competing processes and a fresh restart', async () => {
    const child = async () => {
      const code = "import {authorizeSharedAttempt} from './src/x402-shared-budget.js';" +
        "console.log(JSON.stringify(await authorizeSharedAttempt({amountMicroUsd:'30000'})))";
      const { stdout } = await promisify(execFile)(process.execPath, ['--input-type=module', '-e', code],
        { env: { NANSEN_X402_LEDGER: path, NANSEN_X402_24H_MAX_AMOUNT: '0.05' } });
      return JSON.parse(stdout);
    };
    const results = await Promise.all(Array.from({ length: 4 }, child));
    expect(results.filter(x => x.ok)).toHaveLength(1);
    for (const denied of results.filter(x => !x.ok)) expect(denied.reason).toContain('cap exceeded');
    expect((await child()).reason).toContain('cap exceeded');
  }, 15000);
});
