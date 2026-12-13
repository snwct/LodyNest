export type UsageRange = 'month' | 'day' | 'week' | 'total';

export type SessionUsageRow = {
  userId: string;
  inputTokens: number;
  outputTokens: number;
  cacheReadInputTokens: number;
  cacheCreationInputTokens: number;
  reasoningOutputTokens: number;
  costUSD: number;
  modelUsageJson: string;
  updatedAt: number;
};

export type ModelUsageRecord = {
  inputTokens?: number;
  outputTokens?: number;
  cacheReadInputTokens?: number;
  cacheCreationInputTokens?: number;
  reasoningOutputTokens?: number;
  costUSD?: number;
  webSearchRequests?: number;
};

export const DAY_MS = 24 * 3600_000;

export function utcDayStart(ts: number): number {
  return Math.floor(ts / DAY_MS) * DAY_MS;
}

export function rangeBounds(range: UsageRange, now: number): { startMs: number; endMs: number } {
  const endMs = now;
  if (range === 'day') return { startMs: now - DAY_MS, endMs };
  if (range === 'week') return { startMs: now - 7 * DAY_MS, endMs };
  if (range === 'month') return { startMs: now - 30 * DAY_MS, endMs };
  return { startMs: 0, endMs };
}

function finiteNonNegative(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : 0;
}

function hasFiniteCost(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

export function parseModelUsageJson(raw: string): Record<string, ModelUsageRecord> {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    return parsed as Record<string, ModelUsageRecord>;
  } catch {
    return {};
  }
}

export function resolvePersistedRowCostUSD(
  usageCostUSD: number | undefined,
  modelUsage: unknown
): number {
  if (hasFiniteCost(usageCostUSD)) return usageCostUSD;
  if (!modelUsage || typeof modelUsage !== 'object' || Array.isArray(modelUsage)) return 0;
  let sum = 0;
  for (const entry of Object.values(modelUsage as Record<string, unknown>)) {
    if (entry && typeof entry === 'object' && hasFiniteCost((entry as ModelUsageRecord).costUSD)) {
      sum += (entry as ModelUsageRecord).costUSD!;
    }
  }
  return sum;
}

function analyzeRowModelUsage(row: SessionUsageRow): {
  entries: Array<[string, ModelUsageRecord]>;
  rowCostUSD: number;
  unpricedModelIds: string[];
} {
  const modelUsage = parseModelUsageJson(row.modelUsageJson);
  const entries = Object.entries(modelUsage);
  let modelCostSum = 0;
  const unpricedModelIds: string[] = [];

  for (const [modelId, mu] of entries) {
    if (!mu || typeof mu !== 'object') continue;
    if (hasFiniteCost(mu.costUSD)) {
      modelCostSum += mu.costUSD;
      continue;
    }
    const mTokens =
      finiteNonNegative(mu.inputTokens) +
      finiteNonNegative(mu.outputTokens) +
      finiteNonNegative(mu.cacheReadInputTokens) +
      finiteNonNegative(mu.cacheCreationInputTokens) +
      finiteNonNegative(mu.reasoningOutputTokens);
    // Single-model legacy rows that only set top-level `row.costUSD > 0` are priced.
    if (mTokens > 0 && !(entries.length === 1 && hasFiniteCost(row.costUSD) && row.costUSD > 0)) {
      unpricedModelIds.push(modelId);
    }
  }

  const rowCostUSD =
    hasFiniteCost(row.costUSD) && row.costUSD > 0 ? row.costUSD : modelCostSum;

  return { entries, rowCostUSD, unpricedModelIds };
}

export function aggregateSummary(
  workspaceId: string,
  range: UsageRange,
  rows: SessionUsageRow[],
  now: number
) {
  const { startMs } = rangeBounds(range, now);
  const filtered = rows.filter((r) => r.updatedAt >= startMs);

  let totalTokens = 0;
  let totalCostUSD = 0;
  const totalModelUsage: Record<string, Record<string, number>> = {};
  const byUserMap = new Map<
    string,
    { userId: string; tokens: number; costUSD: number; modelUsage: Record<string, Record<string, number>> }
  >();

  for (const row of filtered) {
    const tokens =
      row.inputTokens +
      row.outputTokens +
      row.cacheReadInputTokens +
      row.cacheCreationInputTokens +
      row.reasoningOutputTokens;
    const { entries, rowCostUSD } = analyzeRowModelUsage(row);
    totalTokens += tokens;
    totalCostUSD += rowCostUSD;

    let userEntry = byUserMap.get(row.userId);
    if (!userEntry) {
      userEntry = { userId: row.userId, tokens: 0, costUSD: 0, modelUsage: {} };
      byUserMap.set(row.userId, userEntry);
    }
    userEntry.tokens += tokens;
    userEntry.costUSD += rowCostUSD;

    for (const [modelId, usage] of entries) {
      for (const target of [totalModelUsage, userEntry.modelUsage]) {
        const prev = target[modelId] ?? {
          inputTokens: 0,
          outputTokens: 0,
          cacheReadInputTokens: 0,
          cacheCreationInputTokens: 0,
          reasoningOutputTokens: 0,
          costUSD: 0,
          webSearchRequests: 0,
        };
        prev.inputTokens += finiteNonNegative(usage.inputTokens);
        prev.outputTokens += finiteNonNegative(usage.outputTokens);
        prev.cacheReadInputTokens += finiteNonNegative(usage.cacheReadInputTokens);
        prev.cacheCreationInputTokens += finiteNonNegative(usage.cacheCreationInputTokens);
        prev.reasoningOutputTokens += finiteNonNegative(usage.reasoningOutputTokens);
        prev.costUSD += hasFiniteCost(usage.costUSD) ? usage.costUSD : 0;
        prev.webSearchRequests += finiteNonNegative(usage.webSearchRequests);
        target[modelId] = prev;
      }
    }
  }

  return {
    workspaceId,
    range,
    totals: {
      tokens: totalTokens,
      costUSD: totalCostUSD,
      modelUsage: totalModelUsage,
    },
    byUser: Array.from(byUserMap.values()),
  };
}

export function buildTimeline(
  workspaceId: string,
  range: UsageRange,
  granularity: 'hour' | 'day' | undefined,
  rows: SessionUsageRow[],
  now: number
) {
  const { startMs, endMs } = rangeBounds(range, now);
  const bucketSizeMs =
    granularity === 'hour' || range === 'day' ? 3600_000 : DAY_MS;
  const filtered = rows.filter((r) => r.updatedAt >= startMs && r.updatedAt <= endMs);

  const bucketsMap = new Map<
    number,
    {
      bucketStartMs: number;
      bucketLabel: string;
      tokens: number;
      costUSD: number;
      byModel: Map<string, { modelId: string; tokens: number; costUSD: number }>;
      byUser: Map<string, { userId: string; tokens: number; costUSD: number }>;
    }
  >();

  let totalTokens = 0;
  let totalCostUSD = 0;
  const unpricedModels = new Set<string>();
  const breakdown = {
    inputTokens: 0,
    outputTokens: 0,
    cacheReadInputTokens: 0,
    cacheCreationInputTokens: 0,
    reasoningOutputTokens: 0,
  };
  const users: Record<string, { name?: string; email?: string; image?: string | null }> = {};

  for (const row of filtered) {
    const tokens =
      row.inputTokens +
      row.outputTokens +
      row.cacheReadInputTokens +
      row.cacheCreationInputTokens +
      row.reasoningOutputTokens;
    const { entries, rowCostUSD, unpricedModelIds } = analyzeRowModelUsage(row);
    for (const modelId of unpricedModelIds) unpricedModels.add(modelId);

    totalTokens += tokens;
    totalCostUSD += rowCostUSD;
    breakdown.inputTokens += row.inputTokens;
    breakdown.outputTokens += row.outputTokens;
    breakdown.cacheReadInputTokens += row.cacheReadInputTokens;
    breakdown.cacheCreationInputTokens += row.cacheCreationInputTokens;
    breakdown.reasoningOutputTokens += row.reasoningOutputTokens;
    users[row.userId] = users[row.userId] ?? { image: null };

    const bucketStart = Math.floor(row.updatedAt / bucketSizeMs) * bucketSizeMs;
    let bucket = bucketsMap.get(bucketStart);
    if (!bucket) {
      bucket = {
        bucketStartMs: bucketStart,
        bucketLabel: new Date(bucketStart).toISOString().slice(0, bucketSizeMs === DAY_MS ? 10 : 13),
        tokens: 0,
        costUSD: 0,
        byModel: new Map(),
        byUser: new Map(),
      };
      bucketsMap.set(bucketStart, bucket);
    }
    bucket.tokens += tokens;
    bucket.costUSD += rowCostUSD;

    const u = bucket.byUser.get(row.userId) ?? { userId: row.userId, tokens: 0, costUSD: 0 };
    u.tokens += tokens;
    u.costUSD += rowCostUSD;
    bucket.byUser.set(row.userId, u);

    for (const [modelId, mu] of entries) {
      const mTokens =
        finiteNonNegative(mu.inputTokens) +
        finiteNonNegative(mu.outputTokens) +
        finiteNonNegative(mu.cacheReadInputTokens) +
        finiteNonNegative(mu.cacheCreationInputTokens) +
        finiteNonNegative(mu.reasoningOutputTokens);
      const mCost = hasFiniteCost(mu.costUSD)
        ? mu.costUSD
        : entries.length === 1 && rowCostUSD > 0
          ? rowCostUSD
          : 0;
      const m = bucket.byModel.get(modelId) ?? { modelId, tokens: 0, costUSD: 0 };
      m.tokens += mTokens;
      m.costUSD += mCost;
      bucket.byModel.set(modelId, m);
    }
  }

  const buckets = Array.from(bucketsMap.values())
    .sort((a, b) => a.bucketStartMs - b.bucketStartMs)
    .map((b) => ({
      bucketStartMs: b.bucketStartMs,
      bucketLabel: b.bucketLabel,
      tokens: b.tokens,
      costUSD: b.costUSD,
      byModel: Array.from(b.byModel.values()),
      byUser: Array.from(b.byUser.values()),
    }));

  const sortedUnpriced = Array.from(unpricedModels).sort();

  return {
    workspaceId,
    range,
    startMs,
    endMs,
    bucketSizeMs,
    totals: {
      tokens: totalTokens,
      costUSD: totalCostUSD,
      ...(sortedUnpriced.length > 0 ? { unpricedModels: sortedUnpriced } : {}),
      breakdown,
    },
    users,
    buckets,
  };
}

export function buildUsageDay(
  workspaceId: string,
  dayStartMs: number,
  rows: SessionUsageRow[]
) {
  const totals: {
    tokens: number;
    costUSD: number;
    unpricedModels?: string[];
    inputTokens: number;
    outputTokens: number;
    cacheReadInputTokens: number;
    cacheCreationInputTokens: number;
    reasoningOutputTokens: number;
    webSearchRequests: number;
  } = {
    tokens: 0,
    costUSD: 0,
    inputTokens: 0,
    outputTokens: 0,
    cacheReadInputTokens: 0,
    cacheCreationInputTokens: 0,
    reasoningOutputTokens: 0,
    webSearchRequests: 0,
  };
  const unpricedModels = new Set<string>();
  const byModel = new Map<string, { modelId: string; tokens: number; costUSD: number }>();
  const byUser = new Map<string, { userId: string; tokens: number; costUSD: number }>();
  const users: Record<string, { name?: string; email?: string; image?: string | null }> = {};

  for (const r of rows) {
    const t =
      r.inputTokens +
      r.outputTokens +
      r.cacheReadInputTokens +
      r.cacheCreationInputTokens +
      r.reasoningOutputTokens;
    const { entries, rowCostUSD, unpricedModelIds } = analyzeRowModelUsage(r);
    for (const modelId of unpricedModelIds) unpricedModels.add(modelId);

    totals.tokens += t;
    totals.costUSD += rowCostUSD;
    totals.inputTokens += r.inputTokens;
    totals.outputTokens += r.outputTokens;
    totals.cacheReadInputTokens += r.cacheReadInputTokens;
    totals.cacheCreationInputTokens += r.cacheCreationInputTokens;
    totals.reasoningOutputTokens += r.reasoningOutputTokens;
    users[r.userId] = users[r.userId] ?? { image: null };

    const u = byUser.get(r.userId) ?? { userId: r.userId, tokens: 0, costUSD: 0 };
    u.tokens += t;
    u.costUSD += rowCostUSD;
    byUser.set(r.userId, u);

    for (const [modelId, mData] of entries) {
      totals.webSearchRequests += finiteNonNegative(mData.webSearchRequests);
      const mt =
        finiteNonNegative(mData.inputTokens) +
        finiteNonNegative(mData.outputTokens) +
        finiteNonNegative(mData.cacheReadInputTokens) +
        finiteNonNegative(mData.cacheCreationInputTokens) +
        finiteNonNegative(mData.reasoningOutputTokens);
      const mc = hasFiniteCost(mData.costUSD)
        ? mData.costUSD
        : entries.length === 1 && rowCostUSD > 0
          ? rowCostUSD
          : 0;
      const m = byModel.get(modelId) ?? { modelId, tokens: 0, costUSD: 0 };
      m.tokens += mt;
      m.costUSD += mc;
      byModel.set(modelId, m);
    }
  }

  const sortedUnpriced = Array.from(unpricedModels).sort();
  if (sortedUnpriced.length > 0) {
    totals.unpricedModels = sortedUnpriced;
  }

  return {
    workspaceId,
    dayStartMs,
    date: new Date(dayStartMs).toISOString().slice(0, 10),
    totals,
    byModel: Array.from(byModel.values()),
    byUser: Array.from(byUser.values()),
    users,
  };
}
