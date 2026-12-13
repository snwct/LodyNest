import { mutation, query } from './_generated/server';
import { v } from 'convex/values';
import { getAuthenticatedUser, resolveCliApiKey } from './lib/session';
import {
  aggregateSummary,
  buildTimeline,
  buildUsageDay,
  DAY_MS,
  parseModelUsageJson,
  resolvePersistedRowCostUSD,
  utcDayStart,
} from './lib/usageAggregation';

// --- CloudApi `usage` namespace (7 public functions) ---

export const getWorkspaceUsageSummary = query({
  args: {
    workspaceId: v.string(),
    range: v.union(v.literal('month'), v.literal('day'), v.literal('week'), v.literal('total')),
  },
  handler: async (ctx, args) => {
    await getAuthenticatedUser(ctx);
    const rows = await ctx.db
      .query('sessionUsage')
      .withIndex('by_workspace', (q) => q.eq('workspaceId', args.workspaceId))
      .collect();
    return aggregateSummary(args.workspaceId, args.range, rows, Date.now());
  },
});

export const getWorkspaceUsageTimeline = query({
  args: {
    workspaceId: v.string(),
    range: v.union(v.literal('month'), v.literal('day'), v.literal('week'), v.literal('total')),
    granularity: v.optional(v.union(v.literal('hour'), v.literal('day'))),
  },
  handler: async (ctx, args) => {
    await getAuthenticatedUser(ctx);
    const rows = await ctx.db
      .query('sessionUsage')
      .withIndex('by_workspace', (q) => q.eq('workspaceId', args.workspaceId))
      .collect();
    return buildTimeline(args.workspaceId, args.range, args.granularity, rows, Date.now());
  },
});

export const getWorkspaceUsageCalendar = query({
  args: { workspaceId: v.string() },
  handler: async (ctx, args) => {
    await getAuthenticatedUser(ctx);
    const now = Date.now();
    const todayStart = utcDayStart(now);
    const startMs = todayStart - 89 * DAY_MS;
    const rows = await ctx.db
      .query('sessionUsage')
      .withIndex('by_workspace', (q) => q.eq('workspaceId', args.workspaceId))
      .collect();

    const byDay = new Map<number, { tokens: number; costUSD: number }>();
    for (const r of rows) {
      const prev = byDay.get(r.dayStartMs) ?? { tokens: 0, costUSD: 0 };
      prev.tokens +=
        r.inputTokens +
        r.outputTokens +
        r.cacheReadInputTokens +
        r.cacheCreationInputTokens +
        r.reasoningOutputTokens;
      prev.costUSD +=
        r.costUSD > 0
          ? r.costUSD
          : resolvePersistedRowCostUSD(undefined, parseModelUsageJson(r.modelUsageJson));
      byDay.set(r.dayStartMs, prev);
    }

    const days = [];
    for (let ts = startMs; ts <= todayStart; ts += DAY_MS) {
      const entry = byDay.get(ts);
      days.push({
        dayStartMs: ts,
        date: new Date(ts).toISOString().slice(0, 10),
        tokens: entry?.tokens ?? 0,
        costUSD: entry?.costUSD ?? 0,
        isFuture: ts > todayStart,
      });
    }

    return {
      workspaceId: args.workspaceId,
      timezone: 'UTC' as const,
      startMs,
      endMs: todayStart + DAY_MS,
      days,
    };
  },
});

export const getWorkspaceUsageDay = query({
  args: { workspaceId: v.string(), dayStartMs: v.number() },
  handler: async (ctx, args) => {
    await getAuthenticatedUser(ctx);
    const rows = await ctx.db
      .query('sessionUsage')
      .withIndex('by_workspace_day', (q) =>
        q.eq('workspaceId', args.workspaceId).eq('dayStartMs', args.dayStartMs)
      )
      .collect();
    return buildUsageDay(args.workspaceId, args.dayStartMs, rows);
  },
});

export const getWorkspaceUsageSummaryBundleFromCliToken = query({
  args: { workspaceId: v.string(), cliToken: v.string() },
  handler: async (ctx, args) => {
    const key = await resolveCliApiKey(ctx, args.cliToken);
    if (!key) throw new Error('Unauthorized');
    const now = Date.now();
    const rows = await ctx.db
      .query('sessionUsage')
      .withIndex('by_workspace', (q) => q.eq('workspaceId', args.workspaceId))
      .collect();
    return {
      workspaceId: args.workspaceId,
      endMs: now,
      total: aggregateSummary(args.workspaceId, 'total', rows, now),
      day: aggregateSummary(args.workspaceId, 'day', rows, now),
      week: aggregateSummary(args.workspaceId, 'week', rows, now),
      month: aggregateSummary(args.workspaceId, 'month', rows, now),
    };
  },
});

export const getWorkspaceUsageTimelineFromCliToken = query({
  args: {
    workspaceId: v.string(),
    cliToken: v.string(),
    range: v.union(v.literal('month'), v.literal('day'), v.literal('week'), v.literal('total')),
  },
  handler: async (ctx, args) => {
    const key = await resolveCliApiKey(ctx, args.cliToken);
    if (!key) throw new Error('Unauthorized');
    const rows = await ctx.db
      .query('sessionUsage')
      .withIndex('by_workspace', (q) => q.eq('workspaceId', args.workspaceId))
      .collect();
    return buildTimeline(args.workspaceId, args.range, undefined, rows, Date.now());
  },
});

export const upsertSessionUsageFromCli = mutation({
  args: {
    usage: v.object({
      cacheCreationInputTokens: v.optional(v.number()),
      reasoningOutputTokens: v.optional(v.number()),
      costUSD: v.optional(v.number()),
      contextWindow: v.optional(v.number()),
      inputTokens: v.number(),
      outputTokens: v.number(),
      cacheReadInputTokens: v.number(),
    }),
    userId: v.string(),
    workspaceId: v.string(),
    sessionId: v.string(),
    machineId: v.string(),
    acpSessionId: v.string(),
    cliType: v.string(),
    modelUsage: v.any(),
    cliToken: v.string(),
  },
  handler: async (ctx, args) => {
    const key = await resolveCliApiKey(ctx, args.cliToken);
    if (!key) return { success: false };

    const now = Date.now();
    const existing = await ctx.db
      .query('sessionUsage')
      .withIndex('by_workspace_session', (q) =>
        q
          .eq('workspaceId', args.workspaceId)
          .eq('sessionId', args.sessionId)
          .eq('acpSessionId', args.acpSessionId)
      )
      .first();

    const record = {
      workspaceId: args.workspaceId,
      userId: args.userId,
      sessionId: args.sessionId,
      machineId: args.machineId,
      acpSessionId: args.acpSessionId,
      cliType: args.cliType,
      inputTokens: args.usage.inputTokens,
      outputTokens: args.usage.outputTokens,
      cacheReadInputTokens: args.usage.cacheReadInputTokens,
      cacheCreationInputTokens: args.usage.cacheCreationInputTokens ?? 0,
      reasoningOutputTokens: args.usage.reasoningOutputTokens ?? 0,
      costUSD: resolvePersistedRowCostUSD(args.usage.costUSD, args.modelUsage),
      modelUsageJson: JSON.stringify(args.modelUsage ?? {}),
      dayStartMs: utcDayStart(now),
      updatedAt: now,
    };

    if (existing) {
      await ctx.db.patch(existing._id, record);
    } else {
      await ctx.db.insert('sessionUsage', record);
    }
    return { success: true };
  },
});
