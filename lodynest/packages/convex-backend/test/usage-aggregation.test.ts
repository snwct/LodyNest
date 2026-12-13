import test from 'node:test';
import assert from 'node:assert/strict';
import {
  aggregateSummary,
  buildTimeline,
  buildUsageDay,
  DAY_MS,
  resolvePersistedRowCostUSD,
  utcDayStart,
  type SessionUsageRow,
} from '../convex/lib/usageAggregation.ts';

const NOW = Date.UTC(2026, 11, 13, 12, 0, 0);
const TODAY = utcDayStart(NOW);

function makeRow(partial: Partial<SessionUsageRow> & { modelUsage: Record<string, unknown> }): SessionUsageRow {
  const { modelUsage, ...rest } = partial;
  return {
    userId: 'user-1',
    inputTokens: 1_000,
    outputTokens: 200,
    cacheReadInputTokens: 0,
    cacheCreationInputTokens: 0,
    reasoningOutputTokens: 0,
    costUSD: 0,
    modelUsageJson: JSON.stringify(modelUsage),
    updatedAt: NOW - 1_000,
    ...rest,
  };
}

test('resolvePersistedRowCostUSD preserves explicit costUSD and sums priced models when aggregate costUSD is omitted', () => {
  assert.equal(resolvePersistedRowCostUSD(1.25, {}), 1.25);
  assert.equal(resolvePersistedRowCostUSD(0, { free: { inputTokens: 100, costUSD: 0 } }), 0);
  assert.equal(
    resolvePersistedRowCostUSD(undefined, {
      'gpt-6.3-astra': { inputTokens: 1000, outputTokens: 200, costUSD: 4.2 },
      'gpt-6.3-astra/max': { inputTokens: 500, outputTokens: 100 },
    }),
    4.2
  );
  assert.equal(
    resolvePersistedRowCostUSD(undefined, {
      'local-llm': { inputTokens: 500, outputTokens: 100 },
    }),
    0
  );
});

test('buildTimeline and buildUsageDay distinguish unpriced usage, partial costs, and genuinely free ($0) models', () => {
  // 1. Genuinely free ($0) model has explicit numeric costUSD === 0 -> NOT unpriced
  const freeRow = makeRow({
    costUSD: 0,
    modelUsage: {
      'free-model': { inputTokens: 1_000, outputTokens: 200, cacheReadInputTokens: 0, costUSD: 0 },
    },
  });
  const freeTimeline = buildTimeline('ws-1', 'day', 'hour', [freeRow], NOW);
  assert.equal(freeTimeline.totals.costUSD, 0);
  assert.equal(freeTimeline.totals.unpricedModels, undefined);

  const freeDay = buildUsageDay('ws-1', TODAY, [freeRow]);
  assert.equal(freeDay.totals.costUSD, 0);
  assert.equal(freeDay.totals.unpricedModels, undefined);

  // 2. Unpriced-only row -> costUSD === 0 AND unpricedModels lists the model
  const unpricedRow = makeRow({
    costUSD: 0,
    modelUsage: {
      'synthetic-unpriced': { inputTokens: 800, outputTokens: 200, cacheReadInputTokens: 0 },
    },
  });
  const unpricedTimeline = buildTimeline('ws-1', 'day', 'hour', [unpricedRow], NOW);
  assert.equal(unpricedTimeline.totals.costUSD, 0);
  assert.deepEqual(unpricedTimeline.totals.unpricedModels, ['synthetic-unpriced']);

  const unpricedDay = buildUsageDay('ws-1', TODAY, [unpricedRow]);
  assert.equal(unpricedDay.totals.costUSD, 0);
  assert.deepEqual(unpricedDay.totals.unpricedModels, ['synthetic-unpriced']);

  // 3. Mixed priced + unpriced row (e.g. Codex gpt-6.3-astra + cache-write gpt-6.3-astra/max)
  // Also tests zero-token reset model (must NOT be flagged as unpriced)
  const mixedRow = makeRow({
    inputTokens: 2_000,
    outputTokens: 400,
    costUSD: 0, // Even if a pre-fix DB row had row.costUSD === 0, per-model costs are recovered
    modelUsage: {
      'gpt-6.3-astra': { inputTokens: 1_000, outputTokens: 200, cacheReadInputTokens: 0, costUSD: 12.5 },
      'gpt-6.3-astra/max': { inputTokens: 1_000, outputTokens: 200, cacheReadInputTokens: 0 },
      'zero-reset': { inputTokens: 0, outputTokens: 0, cacheReadInputTokens: 0 },
    },
  });
  const mixedTimeline = buildTimeline('ws-1', 'week', 'day', [mixedRow, unpricedRow], NOW);
  assert.equal(mixedTimeline.totals.costUSD, 12.5);
  assert.deepEqual(mixedTimeline.totals.unpricedModels, ['gpt-6.3-astra/max', 'synthetic-unpriced']);

  const mixedDay = buildUsageDay('ws-1', TODAY, [mixedRow, unpricedRow]);
  assert.equal(mixedDay.totals.costUSD, 12.5);
  assert.deepEqual(mixedDay.totals.unpricedModels, ['gpt-6.3-astra/max', 'synthetic-unpriced']);

  const summary = aggregateSummary('ws-1', 'week', [mixedRow], NOW);
  assert.equal(summary.totals.costUSD, 12.5);
});

test('single-model legacy row with positive row.costUSD is not falsely flagged as unpriced', () => {
  const legacyPricedRow = makeRow({
    costUSD: 3.75,
    updatedAt: NOW - DAY_MS / 2,
    modelUsage: {
      'claude-legacy': { inputTokens: 1_000, outputTokens: 200, cacheReadInputTokens: 0 },
    },
  });
  const timeline = buildTimeline('ws-1', 'day', 'hour', [legacyPricedRow], NOW);
  assert.equal(timeline.totals.costUSD, 3.75);
  assert.equal(timeline.totals.unpricedModels, undefined);
  assert.equal(timeline.buckets[0]?.byModel[0]?.costUSD, 3.75);

  const day = buildUsageDay('ws-1', TODAY, [legacyPricedRow]);
  assert.equal(day.totals.costUSD, 3.75);
  assert.equal(day.totals.unpricedModels, undefined);
  assert.equal(day.byModel[0]?.costUSD, 3.75);
});
