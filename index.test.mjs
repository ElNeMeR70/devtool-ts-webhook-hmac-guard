import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeInput } from './index.mjs';

test('devtool-ts-webhook-hmac-guard executes deterministically', () => {
  const res = analyzeInput('{"version":"1.2.3","API_SECRET":"xyz"}', { tsMs: 1700000000000 });
  assert.equal(res.tool, 'devtool-ts-webhook-hmac-guard');
  assert.ok(res.bytes > 0);
  assert.equal(res.fingerprint.length, 16);
});
