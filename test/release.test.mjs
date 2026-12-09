import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { guardrails, rule } from '../src/policy.ts';
import { requestMessage } from '../src/protocol.ts';

test('binds the method, target, body digest and relay identity into the signature', async () => {
  const body = new TextEncoder().encode('{"name":"relay-fixture"}');
  const url = new URL('/v1/servers?page=2', 'https://api.hetzner.cloud');
  const message = await requestMessage('POST', url, body, '1000', 'nonce', 'relay', 'key');
  assert.deepEqual(JSON.parse(new TextDecoder().decode(message)), [
    'monovps-relay-request-v1',
    'POST',
    '/v1/servers',
    'page=2',
    createHash('sha256').update(body).digest('hex'),
    '1000',
    'nonce',
    'relay',
    'key',
  ]);
});

test('applies placement and count guardrails and rejects provider routes outside the allowlist', () => {
  const config = {
    ALLOWED_PLANS: '118',
    ALLOWED_REGIONS: 'fsn1',
    REQUIRED_LABEL: 'managed-by=monovps',
    MAX_SERVERS: '1',
  };
  assert.deepEqual(guardrails(config), {
    plans: ['118'],
    regions: ['fsn1'],
    requiredLabel: 'managed-by=monovps',
    maxServers: 1,
    recoveryPoints: false,
  });
  assert.throws(() => guardrails({ ...config, MAX_SERVERS: '0' }), /Invalid guardrails/);
  assert.deepEqual(rule('hetzner', 'POST', '/v1/servers'), { kind: 'create' });
  assert.equal(rule('hetzner', 'GET', '/v1/projects'), null);
});
