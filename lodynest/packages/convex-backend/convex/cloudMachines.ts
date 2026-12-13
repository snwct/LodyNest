import { action, mutation, query } from './_generated/server';
import { ConvexError, v } from 'convex/values';

// --- CloudApi `cloudMachines` namespace (12 public functions — managed Cloud Machines disabled in self-hosted mode) ---

const cloudMachineShapeValidator = v.union(v.literal('m-4'), v.literal('m-8'), v.literal('b-16'));
const wakeMilestoneValidator = v.union(
  v.literal('ensure_awake_returned'),
  v.literal('daemon_online'),
  v.literal('turn_processing'),
  v.literal('first_assistant_content')
);

function cloudMachinesUnavailable(): never {
  throw new ConvexError({
    code: 'signing_not_configured',
    message: 'Managed Cloud Machines are not available on self-hosted LodyNest servers.',
  });
}

export const getWorkspaceAccess = query({
  args: { workspaceId: v.string() },
  handler: async (_ctx, args) => ({
    workspaceId: args.workspaceId,
    supported: false,
    status: 'none' as const,
    maxMachines: 0,
    activeMachineCount: 0,
    readyMachineCount: 0,
    provisioningMachineCount: 0,
    defaultShape: 'm-4' as const,
    allowedShapes: [] as Array<'m-4' | 'm-8' | 'b-16'>,
    region: '',
    activatedAt: null,
  }),
});

export const listReadyForWorkspace = query({
  args: { workspaceId: v.string() },
  handler: async () => [],
});

export const redeemAccessSignature = mutation({
  args: { workspaceId: v.string(), signature: v.string() },
  handler: async () => cloudMachinesUnavailable(),
});

export const provision = action({
  args: {
    workspaceId: v.string(),
    displayName: v.optional(v.string()),
    shape: v.optional(cloudMachineShapeValidator),
  },
  handler: async () => cloudMachinesUnavailable(),
});

export const startProvision = action({
  args: {
    workspaceId: v.string(),
    displayName: v.optional(v.string()),
    shape: v.optional(cloudMachineShapeValidator),
  },
  handler: async () => cloudMachinesUnavailable(),
});

export const ensureAwake = action({
  args: { workspaceId: v.string(), lodyMachineId: v.string() },
  handler: async () => cloudMachinesUnavailable(),
});

export const reportWakeClientMilestone = mutation({
  args: {
    receipt: v.string(),
    milestone: wakeMilestoneValidator,
    elapsedMs: v.number(),
  },
  handler: async () => null,
});

export const updateSpec = action({
  args: {
    workspaceId: v.string(),
    lodyMachineId: v.string(),
    shape: cloudMachineShapeValidator,
    restartNow: v.optional(v.boolean()),
  },
  handler: async () => cloudMachinesUnavailable(),
});

export const sleep = action({
  args: { workspaceId: v.string(), lodyMachineId: v.string() },
  handler: async () => cloudMachinesUnavailable(),
});

export const remove = action({
  args: { workspaceId: v.string(), lodyMachineId: v.string() },
  handler: async () => cloudMachinesUnavailable(),
});

export const upsertScheduleAlarm = mutation({
  args: {
    workspaceId: v.string(),
    lodyMachineId: v.string(),
    scheduleId: v.string(),
    enabled: v.boolean(),
    trigger: v.any(),
    activeFrom: v.number(),
  },
  handler: async () => ({ synced: false as const }),
});

export const deleteScheduleAlarm = mutation({
  args: {
    workspaceId: v.string(),
    lodyMachineId: v.string(),
    scheduleId: v.string(),
  },
  handler: async () => ({ deleted: false }),
});
