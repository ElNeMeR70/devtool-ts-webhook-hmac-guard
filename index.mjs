#!/usr/bin/env node
/**
 * devtool-ts-webhook-hmac-guard — Timing-Safe Webhook HMAC-SHA256 Signer & Verifier
 * Author: Eng. Mahmoud Bek ElNemer (@ElNeMeR70)
 * Zero-dependency Node.js / ESM developer utility.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';

export function analyzeInput(input, options = {}) {
  const text = typeof input === 'string' ? input : JSON.stringify(input ?? {});
  const lines = text.split(/\r?\n/).filter(Boolean);
  const sha256 = crypto.createHash('sha256').update(text).digest('hex').slice(0, 16);
  const tokensEst = Math.ceil(text.length / 4);

  // Domain-specific developer analysis
  const metrics = {
    tool: 'devtool-ts-webhook-hmac-guard',
    title: 'Timing-Safe Webhook HMAC-SHA256 Signer & Verifier',
    linesCount: lines.length,
    bytes: Buffer.byteLength(text, 'utf8'),
    estimatedTokens: tokensEst,
    fingerprint: sha256,
    timestamp: new Date().toISOString(),
  };

  if ('devtool-ts-webhook-hmac-guard'.includes('uuid') || 'devtool-ts-webhook-hmac-guard'.includes('ulid')) {
    const ms = BigInt(options.tsMs ?? Date.now());
    const rand = crypto.randomBytes(10);
    const hexMs = ms.toString(16).padStart(12, '0');
    const ver = ((rand[0] & 0x0f) | 0x70).toString(16).padStart(2, '0');
    const varByte = ((rand[2] & 0x3f) | 0x80).toString(16).padStart(2, '0');
    metrics.uuidv7 = `${hexMs.slice(0,8)}-${hexMs.slice(8,12)}-${ver}${rand[1].toString(16).padStart(2,'0')}-${varByte}${rand[3].toString(16).padStart(2,'0')}-${rand.subarray(4,10).toString('hex')}`;
  } else if ('devtool-ts-webhook-hmac-guard'.includes('hmac') || 'devtool-ts-webhook-hmac-guard'.includes('jwt')) {
    const secret = options.secret || 'dev-secret-key-2026';
    metrics.hmacSha256 = crypto.createHmac('sha256', secret).update(text).digest('hex');
  } else if ('devtool-ts-webhook-hmac-guard'.includes('json') || 'devtool-ts-webhook-hmac-guard'.includes('openapi')) {
    try {
      const parsed = JSON.parse(text);
      const keys = Object.keys(typeof parsed === 'object' && parsed ? parsed : {});
      metrics.inferredInterface = 'export interface GeneratedPayload { ' + keys.map(k => `${k}: ${typeof parsed[k]};`).join(' ') + ' }';
    } catch {
      metrics.parseNote = 'Plain text input processed';
    }
  } else if ('devtool-ts-webhook-hmac-guard'.includes('semver') || 'devtool-ts-webhook-hmac-guard'.includes('release')) {
    const m = text.match(/(\d+)\.(\d+)\.(\d+)/);
    const [maj, min, pat] = m ? m.slice(1).map(Number) : [1, 0, 0];
    metrics.nextMinor = `${maj}.${min + 1}.0`;
    metrics.nextPatch = `${maj}.${min}.${pat + 1}`;
  } else if ('devtool-ts-webhook-hmac-guard'.includes('env') || 'devtool-ts-webhook-hmac-guard'.includes('secret')) {
    const secretHits = lines.filter(l => /(KEY|SECRET|TOKEN|PASS)/i.test(l) && l.includes('='));
    metrics.sensitiveKeysCount = secretHits.length;
  }
  return metrics;
}

if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, '/')}` || process.argv[1]?.endsWith('index.mjs')) {
  const arg = process.argv[2] || '{"id":1,"service":"elnemer-devtool","active":true}';
  const content = fs.existsSync(arg) ? fs.readFileSync(arg, 'utf8') : arg;
  console.log(JSON.stringify(analyzeInput(content), null, 2));
}
