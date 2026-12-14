import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildMachineDeregisterPlan,
  validateSelfDeregisterCredential,
  type DeregisterKeyCandidate,
} from '../convex/lib/machineDeregister.ts';

test('validateSelfDeregisterCredential allows machine auto/pairing keys and rejects manual/service/mismatched keys', () => {
  const autoKey: DeregisterKeyCandidate = {
    id: 'k_auto',
    keyId: 'key_auto',
    userId: 'user_1',
    source: 'auto',
  };
  assert.deepEqual(
    validateSelfDeregisterCredential({
      rawToken: 'ln_cli_abc123',
      machineId: 'mach_1',
      key: autoKey,
    }),
    { ok: true, machineId: 'mach_1', ownerUserId: 'user_1' }
  );

  const pairingKey: DeregisterKeyCandidate = {
    id: 'k_pair',
    keyId: 'key_pair',
    userId: 'user_1',
    source: 'pairing',
    machineId: 'mach_1',
    workspaceId: 'ws_1',
  };
  assert.deepEqual(
    validateSelfDeregisterCredential({
      rawToken: 'ln_cli_pair123',
      machineId: 'mach_1',
      key: pairingKey,
    }),
    { ok: true, machineId: 'mach_1', ownerUserId: 'user_1' }
  );

  // Refuses machine-bound key attempting to deregister a different machine
  assert.deepEqual(
    validateSelfDeregisterCredential({
      rawToken: 'ln_cli_pair123',
      machineId: 'mach_other',
      key: pairingKey,
    }),
    { ok: false, reason: 'machine_id_mismatch' }
  );

  // Refuses manual API keys, lody_token_*, lody_svc_*, svc_ws_* users, and revoked keys
  assert.deepEqual(
    validateSelfDeregisterCredential({
      rawToken: 'ln_cli_manual',
      machineId: 'mach_1',
      key: { ...autoKey, source: 'manual' },
    }),
    { ok: false, reason: 'manual_api_key_forbidden' }
  );
  assert.deepEqual(
    validateSelfDeregisterCredential({
      rawToken: 'lody_token_manual',
      machineId: 'mach_1',
      key: autoKey,
    }),
    { ok: false, reason: 'manual_api_key_forbidden' }
  );
  assert.deepEqual(
    validateSelfDeregisterCredential({
      rawToken: 'lody_svc_workspace',
      machineId: 'mach_1',
      key: autoKey,
    }),
    { ok: false, reason: 'service_key_forbidden' }
  );
  assert.deepEqual(
    validateSelfDeregisterCredential({
      rawToken: 'ln_cli_cloud',
      machineId: 'mach_1',
      key: { ...autoKey, userId: 'svc_ws_123' },
    }),
    { ok: false, reason: 'service_key_forbidden' }
  );
  assert.deepEqual(
    validateSelfDeregisterCredential({
      rawToken: 'ln_cli_revoked',
      machineId: 'mach_1',
      key: { ...autoKey, revokedAt: 1_700_000_000_000 },
    }),
    { ok: false, reason: 'invalid_credential' }
  );
  assert.deepEqual(
    validateSelfDeregisterCredential({
      rawToken: 'ln_cli_missing',
      machineId: 'mach_1',
      key: null,
    }),
    { ok: false, reason: 'invalid_credential' }
  );
});

test('buildMachineDeregisterPlan revokes authenticating and machine-bound keys and removes only owner machine rows', () => {
  const plan = buildMachineDeregisterPlan({
    authKeyId: 'k_auth',
    ownerUserId: 'user_1',
    machineId: 'mach_1',
    userKeys: [
      { id: 'k_auth', keyId: 'key_auth', userId: 'user_1', source: 'auto' },
      { id: 'k_mach1_pair', keyId: 'key_p1', userId: 'user_1', source: 'pairing', machineId: 'mach_1' },
      { id: 'k_mach1_old', keyId: 'key_p2', userId: 'user_1', source: 'pairing', machineId: 'mach_1', revokedAt: 100 },
      { id: 'k_mach2_pair', keyId: 'key_p3', userId: 'user_1', source: 'pairing', machineId: 'mach_2' },
      { id: 'k_manual', keyId: 'key_man', userId: 'user_1', source: 'manual' },
      { id: 'k_other_user', keyId: 'key_u2', userId: 'user_2', source: 'pairing', machineId: 'mach_1' },
    ],
    machineRows: [
      { id: 'm1_ws1', workspaceId: 'ws_1', machineId: 'mach_1', ownerUserId: 'user_1' },
      { id: 'm1_ws2', workspaceId: 'ws_2', machineId: 'mach_1', ownerUserId: 'user_1' },
      { id: 'm1_other_owner', workspaceId: 'ws_3', machineId: 'mach_1', ownerUserId: 'user_2' },
      { id: 'm2_ws1', workspaceId: 'ws_1', machineId: 'mach_2', ownerUserId: 'user_1' },
    ],
    localProjectRows: [
      { id: 'lp1', machineId: 'mach_1', ownerUserId: 'user_1' },
      { id: 'lp_other', machineId: 'mach_1', ownerUserId: 'user_2' },
    ],
    sessionAccessRows: [
      { id: 'sa1', machineId: 'mach_1', ownerUserId: 'user_1' },
      { id: 'sa_other', machineId: 'mach_1', ownerUserId: 'user_2' },
    ],
  });

  assert.deepEqual(plan.revokeKeyIds, ['k_auth', 'k_mach1_pair']);
  assert.equal(plan.revokedCredentialCount, 2);
  assert.deepEqual(plan.deleteMachineRowIds, ['m1_ws1', 'm1_ws2']);
  assert.equal(plan.removedWorkspaceCount, 2);
  assert.deepEqual(plan.deleteLocalProjectRowIds, ['lp1']);
  assert.deepEqual(plan.deleteSessionAccessRowIds, ['sa1']);
});
