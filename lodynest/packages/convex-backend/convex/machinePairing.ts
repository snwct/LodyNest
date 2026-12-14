import { mutation, query } from './_generated/server';
import { v } from 'convex/values';
import { getAuthenticatedUser, requireAuthenticatedUser } from './lib/session';

// --- CloudApi `machinePairing` namespace (3 public functions) ---

export const getRequest = query({
  args: { requestId: v.string() },
  handler: async (ctx, args) => {
    const user = await getAuthenticatedUser(ctx);
    if (!user) return null;
    const row = await ctx.db
      .query('machinePairingRequests')
      .withIndex('by_requestId', (q) => q.eq('requestId', args.requestId))
      .first();
    if (!row || row.userId !== user.userId) return null;
    const normalizedStatus =
      row.status === 'exchanged'
        ? ('registered' as const)
        : Date.now() > row.expiresAt && row.status === 'pending'
          ? ('expired' as const)
          : row.status;
    return {
      id: row.requestId,
      workspaceId: row.workspaceId,
      status: normalizedStatus,
      machineId: row.machineId,
      machineName: row.machineName,
      expiresAt: row.expiresAt,
    };
  },
});

export const cancelRequest = mutation({
  args: { requestId: v.string() },
  handler: async (ctx, args) => {
    const user = await requireAuthenticatedUser(ctx);
    const row = await ctx.db
      .query('machinePairingRequests')
      .withIndex('by_requestId', (q) => q.eq('requestId', args.requestId))
      .first();
    if (row && row.userId === user.userId) {
      await ctx.db.patch(row._id, { status: 'cancelled' });
    }
    return { success: true as const };
  },
});

export const claimFromDesktop = mutation({
  args: {
    machineId: v.string(),
    machineName: v.string(),
    requestId: v.string(),
  },
  handler: async (ctx, args) => {
    const user = await requireAuthenticatedUser(ctx);
    const row = await ctx.db
      .query('machinePairingRequests')
      .withIndex('by_requestId', (q) => q.eq('requestId', args.requestId))
      .first();
    if (!row || row.userId !== user.userId) {
      throw new Error('Pairing request not found');
    }
    await ctx.db.patch(row._id, {
      status: 'claimed',
      machineId: args.machineId,
      machineName: args.machineName,
    });
    return {
      id: row.requestId,
      workspaceId: row.workspaceId,
      status: 'claimed' as const,
      machineId: args.machineId,
      machineName: args.machineName,
      expiresAt: row.expiresAt,
    };
  },
});
