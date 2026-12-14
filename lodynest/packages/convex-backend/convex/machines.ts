import { mutation, query } from './_generated/server';
import { v } from 'convex/values';
import {
  getAuthenticatedUser,
  requireAuthenticatedUser,
  resolveCliApiKey,
  sha256Hex,
} from './lib/session';
import {
  buildMachineDeregisterPlan,
  validateSelfDeregisterCredential,
} from './lib/machineDeregister';

// --- CloudApi `machines` namespace (10 public functions) ---

export const listSessionAccess = query({
  args: { workspaceId: v.string() },
  handler: async (ctx, args) => {
    const user = await getAuthenticatedUser(ctx);
    if (!user) return [];
    const machines = await ctx.db
      .query('machines')
      .withIndex('by_workspace', (q) => q.eq('workspaceId', args.workspaceId))
      .collect();

    const results = [];
    for (const machine of machines) {
      const grants = await ctx.db
        .query('machineSessionAccess')
        .withIndex('by_workspace_machine', (q) =>
          q.eq('workspaceId', args.workspaceId).eq('machineId', machine.machineId)
        )
        .collect();
      const readSharedSessionIds = grants
        .filter((g) => g.audienceType === 'team')
        .map((g) => g.sessionId);
      const memberReadSharedSessions = grants
        .filter((g) => g.audienceType === 'user' && g.targetUserId)
        .map((g) => ({ sessionId: g.sessionId, userId: g.targetUserId! }));
      results.push({
        machineId: machine.machineId,
        readSharedSessionIds,
        memberReadSharedSessions,
        canManage: machine.ownerUserId === user.userId,
      });
    }
    return results;
  },
});

export const setSessionReadSharedWithTeam = mutation({
  args: {
    workspaceId: v.string(),
    machineId: v.string(),
    sessionId: v.string(),
    sharedWithTeam: v.boolean(),
    audience: v.optional(v.union(v.literal('team'), v.object({ userId: v.string() }))),
  },
  handler: async (ctx, args) => {
    const user = await requireAuthenticatedUser(ctx);
    const existing = await ctx.db
      .query('machineSessionAccess')
      .withIndex('by_workspace_machine_session', (q) =>
        q
          .eq('workspaceId', args.workspaceId)
          .eq('machineId', args.machineId)
          .eq('sessionId', args.sessionId)
      )
      .collect();

    const audienceType =
      args.audience && typeof args.audience === 'object' ? ('user' as const) : ('team' as const);
    const targetUserId =
      args.audience && typeof args.audience === 'object' ? args.audience.userId : undefined;

    const matching = existing.find(
      (g) => g.audienceType === audienceType && g.targetUserId === targetUserId
    );
    if (args.sharedWithTeam) {
      if (!matching) {
        await ctx.db.insert('machineSessionAccess', {
          workspaceId: args.workspaceId,
          machineId: args.machineId,
          sessionId: args.sessionId,
          ownerUserId: user.userId,
          audienceType,
          ...(targetUserId ? { targetUserId } : {}),
          updatedAt: Date.now(),
        });
      }
    } else if (matching) {
      await ctx.db.delete(matching._id);
    }
    return { success: true as const };
  },
});

export const listVisibleMachines = query({
  args: { workspaceId: v.string() },
  handler: async (ctx, args) => {
    const user = await getAuthenticatedUser(ctx);
    if (!user) return [];
    const rows = await ctx.db
      .query('machines')
      .withIndex('by_workspace', (q) => q.eq('workspaceId', args.workspaceId))
      .collect();
    return rows
      .filter((m) => m.ownerUserId === user.userId || m.sharedWithTeam)
      .map((m) => ({
        machineId: m.machineId,
        ownerUserId: m.ownerUserId,
        sharedWithTeam: m.sharedWithTeam,
        updatedAt: m.updatedAt,
      }));
  },
});

export const setMachineSharedWithTeam = mutation({
  args: {
    workspaceId: v.string(),
    machineId: v.string(),
    sharedWithTeam: v.boolean(),
  },
  handler: async (ctx, args) => {
    const user = await requireAuthenticatedUser(ctx);
    const row = await ctx.db
      .query('machines')
      .withIndex('by_workspace_machine', (q) =>
        q.eq('workspaceId', args.workspaceId).eq('machineId', args.machineId)
      )
      .first();
    if (!row) {
      throw new Error('Machine not registered');
    }
    if (row.ownerUserId !== user.userId) {
      throw new Error('Only the machine owner can change sharing');
    }
    await ctx.db.patch(row._id, {
      sharedWithTeam: args.sharedWithTeam,
      updatedAt: Date.now(),
    });
    return { success: true as const, sharedWithTeam: args.sharedWithTeam };
  },
});

export const deregisterMachineFromCliToken = mutation({
  args: {
    machineId: v.string(),
    cliToken: v.string(),
  },
  handler: async (ctx, args) => {
    const trimmedToken = args.cliToken.trim();
    const tokenHash = trimmedToken ? await sha256Hex(trimmedToken) : '';
    const keyRow = tokenHash
      ? await ctx.db
          .query('cliApiKeys')
          .withIndex('by_tokenHash', (q) => q.eq('tokenHash', tokenHash))
          .first()
      : null;

    const auth = validateSelfDeregisterCredential({
      rawToken: args.cliToken,
      machineId: args.machineId,
      key: keyRow
        ? {
            id: keyRow._id,
            keyId: keyRow.keyId,
            userId: keyRow.userId,
            source: keyRow.source,
            machineId: keyRow.machineId,
            workspaceId: keyRow.workspaceId,
            revokedAt: keyRow.revokedAt,
          }
        : null,
    });
    if (!auth.ok || !keyRow) {
      throw new Error('Unauthorized');
    }

    const [userKeys, machineRows, localProjectRows, sessionAccessRows] = await Promise.all([
      ctx.db
        .query('cliApiKeys')
        .withIndex('by_userId', (q) => q.eq('userId', auth.ownerUserId))
        .collect(),
      ctx.db
        .query('machines')
        .withIndex('by_machineId', (q) => q.eq('machineId', auth.machineId))
        .collect(),
      ctx.db
        .query('localProjects')
        .withIndex('by_machineId', (q) => q.eq('machineId', auth.machineId))
        .collect(),
      ctx.db
        .query('machineSessionAccess')
        .withIndex('by_machineId', (q) => q.eq('machineId', auth.machineId))
        .collect(),
    ]);

    const plan = buildMachineDeregisterPlan({
      authKeyId: keyRow._id,
      ownerUserId: auth.ownerUserId,
      machineId: auth.machineId,
      userKeys: userKeys.map((k) => ({
        id: k._id,
        keyId: k.keyId,
        userId: k.userId,
        source: k.source,
        machineId: k.machineId,
        workspaceId: k.workspaceId,
        revokedAt: k.revokedAt,
      })),
      machineRows: machineRows.map((m) => ({
        id: m._id,
        workspaceId: m.workspaceId,
        machineId: m.machineId,
        ownerUserId: m.ownerUserId,
      })),
      localProjectRows: localProjectRows.map((p) => ({
        id: p._id,
        machineId: p.machineId,
        ownerUserId: p.ownerUserId,
      })),
      sessionAccessRows: sessionAccessRows.map((s) => ({
        id: s._id,
        machineId: s.machineId,
        ownerUserId: s.ownerUserId,
      })),
    });

    const now = Date.now();
    const keyById = new Map(userKeys.map((k) => [String(k._id), k]));
    for (const id of plan.revokeKeyIds) {
      const target = keyById.get(id);
      if (target && target.revokedAt === undefined) {
        await ctx.db.patch(target._id, { revokedAt: now });
      }
    }

    const machineById = new Map(machineRows.map((m) => [String(m._id), m]));
    for (const id of plan.deleteMachineRowIds) {
      const target = machineById.get(id);
      if (target) await ctx.db.delete(target._id);
    }

    const projectById = new Map(localProjectRows.map((p) => [String(p._id), p]));
    for (const id of plan.deleteLocalProjectRowIds) {
      const target = projectById.get(id);
      if (target) await ctx.db.delete(target._id);
    }

    const accessById = new Map(sessionAccessRows.map((s) => [String(s._id), s]));
    for (const id of plan.deleteSessionAccessRowIds) {
      const target = accessById.get(id);
      if (target) await ctx.db.delete(target._id);
    }

    return {
      revokedCredentialCount: plan.revokedCredentialCount,
      removedWorkspaceCount: plan.removedWorkspaceCount,
    };
  },
});

export const upsertMachineRegistrationFromCliToken = mutation({
  args: {
    machineName: v.optional(v.string()),
    workspaceId: v.string(),
    machineId: v.string(),
    cliToken: v.string(),
  },
  handler: async (ctx, args) => {
    const key = await resolveCliApiKey(ctx, args.cliToken);
    if (!key) throw new Error('Unauthorized CLI token');
    const existing = await ctx.db
      .query('machines')
      .withIndex('by_workspace_machine', (q) =>
        q.eq('workspaceId', args.workspaceId).eq('machineId', args.machineId)
      )
      .first();
    const now = Date.now();
    if (existing) {
      await ctx.db.patch(existing._id, {
        ...(args.machineName ? { machineName: args.machineName } : {}),
        updatedAt: now,
      });
      return {
        success: true as const,
        existing: true,
        sharedWithTeam: existing.sharedWithTeam,
      };
    }
    await ctx.db.insert('machines', {
      workspaceId: args.workspaceId,
      machineId: args.machineId,
      ownerUserId: key.userId,
      ...(args.machineName ? { machineName: args.machineName } : {}),
      sharedWithTeam: false,
      createdAt: now,
      updatedAt: now,
    });
    return { success: true as const, existing: false, sharedWithTeam: false };
  },
});

export const canUseMachineFromCliToken = query({
  args: {
    localProjectId: v.optional(v.string()),
    workspaceId: v.string(),
    machineId: v.string(),
    cliToken: v.string(),
    requesterUserId: v.string(),
  },
  handler: async (ctx, args) => {
    const key = await resolveCliApiKey(ctx, args.cliToken);
    if (!key) return { allowed: false as const, reason: 'requester_not_member' as const };
    const machine = await ctx.db
      .query('machines')
      .withIndex('by_workspace_machine', (q) =>
        q.eq('workspaceId', args.workspaceId).eq('machineId', args.machineId)
      )
      .first();
    if (!machine) return { allowed: false as const, reason: 'machine_not_registered' as const };
    if (machine.ownerUserId === args.requesterUserId) {
      return { allowed: true as const };
    }
    if (!machine.sharedWithTeam) {
      return { allowed: false as const, reason: 'not_visible' as const };
    }
    if (args.localProjectId) {
      const project = await ctx.db
        .query('localProjects')
        .withIndex('by_workspace_machine_project', (q) =>
          q
            .eq('workspaceId', args.workspaceId)
            .eq('machineId', args.machineId)
            .eq('localProjectId', args.localProjectId!)
        )
        .first();
      if (!project?.sharedWithTeam) {
        return { allowed: false as const, reason: 'project_not_shared' as const };
      }
    }
    return { allowed: true as const };
  },
});

export const canDelegateMachineUseFromCliToken = query({
  args: {
    localProjectId: v.optional(v.string()),
    workspaceId: v.string(),
    machineId: v.string(),
    cliToken: v.string(),
    requesterUserId: v.string(),
  },
  handler: async (ctx, args) => {
    const key = await resolveCliApiKey(ctx, args.cliToken);
    if (!key) return { allowed: false as const, reason: 'requester_not_member' as const };
    const machine = await ctx.db
      .query('machines')
      .withIndex('by_workspace_machine', (q) =>
        q.eq('workspaceId', args.workspaceId).eq('machineId', args.machineId)
      )
      .first();
    if (!machine) return { allowed: false as const, reason: 'machine_not_registered' as const };
    const bothAllowed =
      (machine.ownerUserId === key.userId || machine.sharedWithTeam) &&
      (machine.ownerUserId === args.requesterUserId || machine.sharedWithTeam);
    if (!bothAllowed) return { allowed: false as const, reason: 'not_visible' as const };
    return { allowed: true as const };
  },
});

export const canRequestSessionReadFromCliToken = query({
  args: {
    cliToken: v.string(),
    workspaceId: v.string(),
    machineId: v.string(),
    sessionId: v.string(),
    rootSessionId: v.string(),
    sessionOwnerUserId: v.optional(v.string()),
    localProjectId: v.optional(v.string()),
    requester: v.object({ userId: v.string(), machineId: v.string() }),
  },
  handler: async (ctx, args) => {
    const key = await resolveCliApiKey(ctx, args.cliToken);
    if (!key) return { allowed: false };
    const machine = await ctx.db
      .query('machines')
      .withIndex('by_workspace_machine', (q) =>
        q.eq('workspaceId', args.workspaceId).eq('machineId', args.machineId)
      )
      .first();
    if (!machine) return { allowed: false };
    if (machine.ownerUserId === args.requester.userId) return { allowed: true };
    const grants = await ctx.db
      .query('machineSessionAccess')
      .withIndex('by_workspace_machine_session', (q) =>
        q
          .eq('workspaceId', args.workspaceId)
          .eq('machineId', args.machineId)
          .eq('sessionId', args.rootSessionId)
      )
      .collect();
    const hit = grants.some(
      (g) => g.audienceType === 'team' || g.targetUserId === args.requester.userId
    );
    return { allowed: hit };
  },
});

export const canRequestMachineFromCliToken = query({
  args: {
    localProjectId: v.optional(v.string()),
    workspaceId: v.string(),
    machineId: v.string(),
    cliToken: v.string(),
  },
  handler: async (ctx, args) => {
    const key = await resolveCliApiKey(ctx, args.cliToken);
    if (!key) return { allowed: false as const, reason: 'not_visible' as const };
    const machine = await ctx.db
      .query('machines')
      .withIndex('by_workspace_machine', (q) =>
        q.eq('workspaceId', args.workspaceId).eq('machineId', args.machineId)
      )
      .first();
    if (!machine) return { allowed: false as const, reason: 'machine_not_registered' as const };
    if (machine.ownerUserId === key.userId || machine.sharedWithTeam) {
      return { allowed: true as const, requesterUserId: key.userId };
    }
    return { allowed: false as const, reason: 'not_visible' as const };
  },
});
