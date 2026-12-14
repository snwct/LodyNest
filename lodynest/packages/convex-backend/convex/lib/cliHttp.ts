import { internalMutation, internalQuery } from '../_generated/server';
import { v } from 'convex/values';
import { sha256Hex } from './session';

function randomTokenHex(bytes = 24): string {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
}

export const createCliApiKey = internalMutation({
  args: {
    userId: v.string(),
    note: v.optional(v.string()),
    source: v.union(v.literal('auto'), v.literal('manual'), v.literal('pairing')),
    machineId: v.optional(v.string()),
    workspaceId: v.optional(v.string()),
  },
  handler: async (ctx, args) => {
    const rawToken = `ln_cli_${randomTokenHex(24)}`;
    const tokenHash = await sha256Hex(rawToken);
    const keyId = `key_${randomTokenHex(10)}`;
    const keyStart = rawToken.slice(0, 14);
    const createdAt = Date.now();

    await ctx.db.insert('cliApiKeys', {
      keyId,
      userId: args.userId,
      tokenHash,
      keyStart,
      note: args.note,
      source: args.source,
      machineId: args.machineId,
      workspaceId: args.workspaceId,
      createdAt,
    });

    return {
      apiKey: rawToken,
      apiKeyId: keyId,
      apiKeyStart: keyStart,
      record: {
        id: keyId,
        name: args.note ?? keyStart,
        keyStart,
        keyPreview: keyStart,
        note: args.note ?? null,
        source: args.source,
        createdAt,
        lastRequest: null,
        expiresAt: null,
        enabled: true,
        ...(args.machineId ? { machineIds: [args.machineId] } : {}),
      },
      keyId,
      token: rawToken,
      keyStart,
      note: args.note ?? null,
      source: args.source,
      createdAt,
    };
  },
});

export const listCliApiKeys = internalQuery({
  args: { userId: v.string() },
  handler: async (ctx, args) => {
    const rows = await ctx.db
      .query('cliApiKeys')
      .withIndex('by_userId', (q) => q.eq('userId', args.userId))
      .collect();
    return rows
      .filter((r) => r.revokedAt === undefined)
      .map((r) => ({
        id: r.keyId,
        name: r.note ?? r.keyStart,
        keyId: r.keyId,
        keyStart: r.keyStart,
        keyPreview: r.keyStart,
        note: r.note ?? null,
        source: r.source,
        machineId: r.machineId ?? null,
        machineIds: r.machineId ? [r.machineId] : [],
        workspaceId: r.workspaceId ?? null,
        createdAt: r.createdAt,
        lastRequest: null,
        expiresAt: null,
        enabled: true,
      }));
  },
});

export const revokeCliApiKey = internalMutation({
  args: { userId: v.string(), keyId: v.string() },
  handler: async (ctx, args) => {
    const row = await ctx.db
      .query('cliApiKeys')
      .withIndex('by_keyId', (q) => q.eq('keyId', args.keyId))
      .first();
    if (!row || row.userId !== args.userId) {
      return { success: false as const, revoked: false };
    }
    if (row.revokedAt === undefined) {
      await ctx.db.patch(row._id, { revokedAt: Date.now() });
    }
    return { success: true as const, revoked: true };
  },
});

export const createMachinePairingRequest = internalMutation({
  args: {
    userId: v.string(),
    workspaceId: v.string(),
    ttlMs: v.optional(v.number()),
  },
  handler: async (ctx, args) => {
    const requestId = `mp_${randomTokenHex(12)}`;
    const pairingToken = `lody_pair_${randomTokenHex(24)}`;
    const tokenHash = await sha256Hex(pairingToken);
    const now = Date.now();
    const expiresAt = now + (args.ttlMs ?? 30 * 60_000);

    await ctx.db.insert('machinePairingRequests', {
      requestId,
      workspaceId: args.workspaceId,
      userId: args.userId,
      tokenHash,
      status: 'pending',
      createdAt: now,
      expiresAt,
    });

    return {
      request: {
        id: requestId,
        status: 'pending' as const,
        expiresAt,
      },
      requestId,
      token: pairingToken,
      workspaceId: args.workspaceId,
      expiresAt,
    };
  },
});

export const exchangeMachinePairingToken = internalMutation({
  args: {
    token: v.string(),
    machineId: v.string(),
    machineName: v.optional(v.string()),
  },
  handler: async (ctx, args) => {
    const tokenHash = await sha256Hex(args.token.trim());
    const row = await ctx.db
      .query('machinePairingRequests')
      .withIndex('by_tokenHash', (q) => q.eq('tokenHash', tokenHash))
      .first();
    if (!row) {
      return { ok: false as const, error: 'pairing_request_not_found' };
    }
    if (row.status === 'cancelled' || row.status === 'exchanged' || row.status === 'registered') {
      return { ok: false as const, error: `pairing_request_${row.status}` };
    }
    if (Date.now() > row.expiresAt) {
      await ctx.db.patch(row._id, { status: 'expired' });
      return { ok: false as const, error: 'pairing_request_expired' };
    }

    const rawCliToken = `ln_cli_${randomTokenHex(24)}`;
    const cliTokenHash = await sha256Hex(rawCliToken);
    const keyId = `key_${randomTokenHex(10)}`;
    const now = Date.now();

    await ctx.db.insert('cliApiKeys', {
      keyId,
      userId: row.userId,
      tokenHash: cliTokenHash,
      keyStart: rawCliToken.slice(0, 14),
      note: args.machineName ? `Machine: ${args.machineName}` : `Machine: ${args.machineId}`,
      source: 'pairing',
      machineId: args.machineId,
      workspaceId: row.workspaceId,
      createdAt: now,
    });

    await ctx.db.patch(row._id, {
      status: 'registered',
      machineId: args.machineId,
      machineName: args.machineName,
    });

    const existingMachine = await ctx.db
      .query('machines')
      .withIndex('by_workspace_machine', (q) =>
        q.eq('workspaceId', row.workspaceId).eq('machineId', args.machineId)
      )
      .first();
    if (!existingMachine) {
      await ctx.db.insert('machines', {
        workspaceId: row.workspaceId,
        machineId: args.machineId,
        ownerUserId: row.userId,
        machineName: args.machineName,
        sharedWithTeam: false,
        createdAt: now,
        updatedAt: now,
      });
    }

    return {
      ok: true as const,
      requestId: row.requestId,
      workspaceId: row.workspaceId,
      userId: row.userId,
      apiKey: rawCliToken,
      token: rawCliToken,
      keyId,
    };
  },
});

export const consumeInviteCode = internalMutation({
  args: { code: v.string() },
  handler: async (ctx, args) => {
    const normalized = args.code.trim();
    if (!normalized) {
      return { valid: false as const, reason: 'invite_required' };
    }
    const row = await ctx.db
      .query('invites')
      .withIndex('by_code', (q) => q.eq('code', normalized))
      .first();
    if (!row) {
      // Check synced invite records (pushed from server secrets.json on start / invite creation)
      const syncedRaw = process.env.LODYNEST_SYNCED_INVITES_JSON?.trim();
      if (syncedRaw) {
        try {
          const synced = JSON.parse(syncedRaw) as Array<{
            code?: string;
            maxUses?: number;
            expiresAt?: string | null;
          }>;
          if (Array.isArray(synced)) {
            const match = synced.find((item) => item?.code?.trim() === normalized);
            if (match) {
              const expiresAtMs = match.expiresAt ? Date.parse(match.expiresAt) : undefined;
              if (expiresAtMs !== undefined && !Number.isNaN(expiresAtMs) && Date.now() > expiresAtMs) {
                return { valid: false as const, reason: 'invite_expired' };
              }
              const maxUses =
                typeof match.maxUses === 'number' && match.maxUses > 0 ? match.maxUses : 1;
              await ctx.db.insert('invites', {
                code: normalized,
                maxUses,
                used: 1,
                createdAt: Date.now(),
                ...(expiresAtMs !== undefined && !Number.isNaN(expiresAtMs)
                  ? { expiresAt: expiresAtMs }
                  : {}),
                revoked: false,
              });
              return { valid: true as const };
            }
          }
        } catch {
          // Ignore malformed synced invite JSON
        }
      }

      // Allow matching configured bootstrap invite env var on first run
      const bootstrapCode = process.env.LODYNEST_BOOTSTRAP_INVITE_CODE?.trim();
      if (bootstrapCode && normalized === bootstrapCode) {
        await ctx.db.insert('invites', {
          code: bootstrapCode,
          maxUses: 5,
          used: 1,
          createdAt: Date.now(),
          revoked: false,
        });
        return { valid: true as const };
      }
      return { valid: false as const, reason: 'invalid_invite_code' };
    }
    if (row.revoked) {
      return { valid: false as const, reason: 'invite_revoked' };
    }
    if (row.expiresAt !== undefined && Date.now() > row.expiresAt) {
      return { valid: false as const, reason: 'invite_expired' };
    }
    if (row.used >= row.maxUses) {
      return { valid: false as const, reason: 'invite_exhausted' };
    }
    await ctx.db.patch(row._id, { used: row.used + 1 });
    return { valid: true as const };
  },
});

export const createBugReport = internalMutation({
  args: {
    userId: v.string(),
    workspaceId: v.optional(v.string()),
    summary: v.string(),
    detailsJson: v.string(),
  },
  handler: async (ctx, args) => {
    const reportId = `bug_${randomTokenHex(10)}`;
    await ctx.db.insert('bugReports', {
      reportId,
      userId: args.userId,
      workspaceId: args.workspaceId,
      summary: args.summary,
      detailsJson: args.detailsJson,
      createdAt: Date.now(),
    });
    return { reportId };
  },
});

export const claimE2eeMachinePairingHttp = internalMutation({
  args: {
    pairingSessionId: v.string(),
    token: v.string(),
    materialJson: v.string(),
    claimMac: v.optional(v.string()),
    locationJson: v.optional(v.string()),
  },
  handler: async (ctx, args) => {
    const row = await ctx.db
      .query('e2eeMachinePairingSessions')
      .withIndex('by_sessionId', (q) => q.eq('pairingSessionId', args.pairingSessionId))
      .first();
    if (!row) {
      return { ok: false as const, status: 404, error: 'pairing_session_not_found' };
    }
    const tokenHash = await sha256Hex(args.token.trim());
    if (tokenHash !== row.tokenHash) {
      return { ok: false as const, status: 403, error: 'invalid_pairing_token' };
    }
    if (Date.now() > row.expiresAt) {
      await ctx.db.patch(row._id, { status: 'expired', updatedAt: Date.now() });
      return { ok: false as const, status: 410, error: 'pairing_expired' };
    }
    if (row.status === 'cancelled' || row.status === 'conflict') {
      return { ok: false as const, status: 409, error: `pairing_${row.status}` };
    }
    if (row.status !== 'pending') {
      // Another machine already claimed it -> record conflict per RemoteMachineStatus contract
      if (
        row.materialJson !== args.materialJson ||
        (args.claimMac !== undefined && row.claimMac !== undefined && row.claimMac !== args.claimMac)
      ) {
        await ctx.db.patch(row._id, {
          status: 'conflict',
          noAdmissionReserved: row.status === 'claimed',
          updatedAt: Date.now(),
        });
        return { ok: false as const, status: 409, error: 'pairing_conflict' };
      }
      return {
        ok: true as const,
        status: 200,
        pairingSessionId: row.pairingSessionId,
        workspaceId: row.workspaceId,
        state: row.status,
      };
    }

    await ctx.db.patch(row._id, {
      status: 'claimed',
      materialJson: args.materialJson,
      ...(args.claimMac ? { claimMac: args.claimMac } : {}),
      locationJson: args.locationJson,
      updatedAt: Date.now(),
    });

    return {
      ok: true as const,
      status: 200,
      pairingSessionId: row.pairingSessionId,
      workspaceId: row.workspaceId,
      state: 'claimed' as const,
    };
  },
});
