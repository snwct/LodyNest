export interface DeregisterKeyCandidate {
  id: string;
  keyId: string;
  userId: string;
  source: 'auto' | 'manual' | 'pairing';
  machineId?: string;
  workspaceId?: string;
  revokedAt?: number;
}

export interface DeregisterMachineRecord {
  id: string;
  workspaceId: string;
  machineId: string;
  ownerUserId: string;
}

export interface DeregisterOwnedMachineRow {
  id: string;
  machineId: string;
  ownerUserId: string;
}

export type SelfDeregisterAuthResult =
  | { ok: true; machineId: string; ownerUserId: string }
  | { ok: false; reason: string };

/**
 * Validates whether a CLI token is permitted to deregister `machineId` from its owner's account
 * (upstream `lody uninstall --remove-from-account` contract).
 *
 * Refuses:
 * - missing/revoked keys or empty machine IDs
 * - manually created API keys (`source === 'manual'` or `lody_token_*`)
 * - workspace service keys (`lody_svc_*`) or Cloud Machine service accounts (`svc_ws_*`)
 * - machine-bound keys attempting to deregister a different machineId
 */
export function validateSelfDeregisterCredential(input: {
  rawToken: string;
  machineId: string;
  key: DeregisterKeyCandidate | null;
}): SelfDeregisterAuthResult {
  const token = input.rawToken.trim();
  const machineId = input.machineId.trim();
  const key = input.key;

  if (!token || !machineId || !key || key.revokedAt !== undefined) {
    return { ok: false, reason: 'invalid_credential' };
  }
  if (key.source === 'manual' || token.startsWith('lody_token_')) {
    return { ok: false, reason: 'manual_api_key_forbidden' };
  }
  if (token.startsWith('lody_svc_') || key.userId.startsWith('svc_ws_')) {
    return { ok: false, reason: 'service_key_forbidden' };
  }
  if (key.machineId && key.machineId !== machineId) {
    return { ok: false, reason: 'machine_id_mismatch' };
  }
  return { ok: true, machineId, ownerUserId: key.userId };
}

export interface MachineDeregisterPlan {
  revokeKeyIds: string[];
  deleteMachineRowIds: string[];
  deleteLocalProjectRowIds: string[];
  deleteSessionAccessRowIds: string[];
  revokedCredentialCount: number;
  removedWorkspaceCount: number;
}

/**
 * Computes the exact set of credentials and machine-scoped registrations to revoke/remove
 * for `ownerUserId` + `machineId`, strictly isolating other users' records and unrelated keys.
 */
export function buildMachineDeregisterPlan(input: {
  authKeyId: string;
  ownerUserId: string;
  machineId: string;
  userKeys: readonly DeregisterKeyCandidate[];
  machineRows: readonly DeregisterMachineRecord[];
  localProjectRows: readonly DeregisterOwnedMachineRow[];
  sessionAccessRows: readonly DeregisterOwnedMachineRow[];
}): MachineDeregisterPlan {
  const revokeKeyIdSet = new Set<string>();
  for (const key of input.userKeys) {
    if (key.userId !== input.ownerUserId || key.revokedAt !== undefined) continue;
    const isAuthKey = key.id === input.authKeyId;
    const isBoundToMachine = key.machineId === input.machineId;
    if (isAuthKey || isBoundToMachine) {
      revokeKeyIdSet.add(key.id);
    }
  }

  const deleteMachineRowIds: string[] = [];
  const removedWorkspaces = new Set<string>();
  for (const row of input.machineRows) {
    if (row.ownerUserId !== input.ownerUserId || row.machineId !== input.machineId) continue;
    deleteMachineRowIds.push(row.id);
    removedWorkspaces.add(row.workspaceId);
  }

  const deleteLocalProjectRowIds: string[] = [];
  for (const row of input.localProjectRows) {
    if (row.ownerUserId !== input.ownerUserId || row.machineId !== input.machineId) continue;
    deleteLocalProjectRowIds.push(row.id);
  }

  const deleteSessionAccessRowIds: string[] = [];
  for (const row of input.sessionAccessRows) {
    if (row.ownerUserId !== input.ownerUserId || row.machineId !== input.machineId) continue;
    deleteSessionAccessRowIds.push(row.id);
  }

  const revokeKeyIds = [...revokeKeyIdSet];
  return {
    revokeKeyIds,
    deleteMachineRowIds,
    deleteLocalProjectRowIds,
    deleteSessionAccessRowIds,
    revokedCredentialCount: revokeKeyIds.length,
    removedWorkspaceCount: removedWorkspaces.size,
  };
}
