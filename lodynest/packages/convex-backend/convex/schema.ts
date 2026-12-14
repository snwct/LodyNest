import { defineSchema, defineTable } from 'convex/server';
import { v } from 'convex/values';

/**
 * Unified LodyNest Convex schema covering:
 * - M1 Core: invites, CLI API keys, machine registrations, session access, local projects, pairing, bug reports
 * - P1 Collab: usage tracking, prompt shortcuts, session sharing, notifications, activity, feedback
 * - M2 E2EE: full workspace ledger, device credentials, key mailbox, epoch staging, join/account/auto/member/machine
 *            pairings, machine sharing CAS, recovery vault, and account security events
 */
export default defineSchema({
  // --- Registration & CLI Auth ---
  invites: defineTable({
    code: v.string(),
    maxUses: v.number(),
    used: v.number(),
    createdByUserId: v.optional(v.string()),
    createdAt: v.number(),
    expiresAt: v.optional(v.number()),
    revoked: v.boolean(),
  }).index('by_code', ['code']),

  cliApiKeys: defineTable({
    keyId: v.string(),
    userId: v.string(),
    tokenHash: v.string(),
    keyStart: v.string(),
    note: v.optional(v.string()),
    source: v.union(v.literal('auto'), v.literal('manual'), v.literal('pairing')),
    machineId: v.optional(v.string()),
    workspaceId: v.optional(v.string()),
    createdAt: v.number(),
    revokedAt: v.optional(v.number()),
  })
    .index('by_tokenHash', ['tokenHash'])
    .index('by_userId', ['userId'])
    .index('by_keyId', ['keyId'])
    .index('by_workspace_machine', ['workspaceId', 'machineId']),

  machinePairingRequests: defineTable({
    requestId: v.string(),
    workspaceId: v.string(),
    userId: v.string(),
    tokenHash: v.string(),
    status: v.union(
      v.literal('pending'),
      v.literal('claimed'),
      v.literal('registered'),
      v.literal('exchanged'),
      v.literal('cancelled'),
      v.literal('expired')
    ),
    machineId: v.optional(v.string()),
    machineName: v.optional(v.string()),
    createdAt: v.number(),
    expiresAt: v.number(),
  })
    .index('by_requestId', ['requestId'])
    .index('by_tokenHash', ['tokenHash']),

  // --- Machines, Local Projects & Access Control ---
  machines: defineTable({
    workspaceId: v.string(),
    machineId: v.string(),
    ownerUserId: v.string(),
    machineName: v.optional(v.string()),
    sharedWithTeam: v.boolean(),
    createdAt: v.number(),
    updatedAt: v.number(),
  })
    .index('by_workspace', ['workspaceId'])
    .index('by_workspace_machine', ['workspaceId', 'machineId'])
    .index('by_machineId', ['machineId']),

  machineSessionAccess: defineTable({
    workspaceId: v.string(),
    machineId: v.string(),
    sessionId: v.string(),
    ownerUserId: v.string(),
    audienceType: v.union(v.literal('team'), v.literal('user')),
    targetUserId: v.optional(v.string()),
    updatedAt: v.number(),
  })
    .index('by_workspace_machine', ['workspaceId', 'machineId'])
    .index('by_workspace_machine_session', ['workspaceId', 'machineId', 'sessionId'])
    .index('by_machineId', ['machineId']),

  localProjects: defineTable({
    workspaceId: v.string(),
    machineId: v.string(),
    localProjectId: v.string(),
    ownerUserId: v.string(),
    sharedWithTeam: v.boolean(),
    updatedAt: v.number(),
  })
    .index('by_workspace', ['workspaceId'])
    .index('by_workspace_machine_project', ['workspaceId', 'machineId', 'localProjectId'])
    .index('by_machineId', ['machineId']),

  // --- Usage, Prompt Shortcuts, Session Sharing, Notifications, Activity & Settings ---
  userSettings: defineTable({
    userId: v.string(),
    usageSharingEnabled: v.boolean(),
    updatedAt: v.number(),
  }).index('by_userId', ['userId']),

  dailyActiveUsers: defineTable({
    workspaceId: v.string(),
    userId: v.string(),
    dayStartMs: v.number(),
  }).index('by_workspace_user_day', ['workspaceId', 'userId', 'dayStartMs']),

  permissionRequests: defineTable({
    workspaceId: v.string(),
    sessionId: v.string(),
    userId: v.string(),
    requestId: v.string(),
    toolCallId: v.string(),
    status: v.union(v.literal('pending'), v.literal('resolved')),
    createdAt: v.number(),
    resolvedAt: v.optional(v.number()),
  }).index('by_request_tool', ['workspaceId', 'sessionId', 'requestId', 'toolCallId']),

  agentFeedback: defineTable({
    feedbackId: v.string(),
    userId: v.string(),
    source: v.union(v.literal('cli'), v.literal('mcp')),
    feedback: v.string(),
    cliVersion: v.string(),
    platform: v.string(),
    arch: v.string(),
    createdAt: v.number(),
  }),

  bugReports: defineTable({
    reportId: v.string(),
    userId: v.string(),
    workspaceId: v.optional(v.string()),
    summary: v.string(),
    detailsJson: v.string(),
    createdAt: v.number(),
  }).index('by_reportId', ['reportId']),

  sessionUsage: defineTable({
    workspaceId: v.string(),
    userId: v.string(),
    sessionId: v.string(),
    machineId: v.string(),
    acpSessionId: v.string(),
    cliType: v.string(),
    inputTokens: v.number(),
    outputTokens: v.number(),
    cacheReadInputTokens: v.number(),
    cacheCreationInputTokens: v.number(),
    reasoningOutputTokens: v.number(),
    costUSD: v.number(),
    modelUsageJson: v.string(),
    dayStartMs: v.number(),
    updatedAt: v.number(),
  })
    .index('by_workspace', ['workspaceId'])
    .index('by_workspace_day', ['workspaceId', 'dayStartMs'])
    .index('by_workspace_session', ['workspaceId', 'sessionId', 'acpSessionId']),

  promptShortcuts: defineTable({
    workspaceId: v.string(),
    shortcutId: v.string(),
    bodyDocId: v.string(),
    ownerUserId: v.string(),
    visibility: v.union(v.literal('private'), v.literal('workspace')),
    status: v.union(v.literal('staged'), v.literal('active'), v.literal('cancelled'), v.literal('revoked')),
    revision: v.optional(v.string()),
    slug: v.optional(v.string()),
    indexBytes: v.optional(v.number()),
    updatedAt: v.number(),
  })
    .index('by_workspace', ['workspaceId'])
    .index('by_workspace_bodyDocId', ['workspaceId', 'bodyDocId'])
    .index('by_workspace_shortcut', ['workspaceId', 'shortcutId']),

  sessionShareRequests: defineTable({
    requestId: v.string(),
    clientRequestId: v.optional(v.string()),
    workspaceId: v.string(),
    sourceSessionId: v.string(),
    sourceTurnId: v.optional(v.string()),
    requesterUserId: v.string(),
    sessionIds: v.array(v.string()),
    purpose: v.string(),
    deliveryPublicKey: v.optional(v.string()),
    deliveryXWingPublicKey: v.optional(v.string()),
    status: v.union(
      v.literal('pending'),
      v.literal('confirmed'),
      v.literal('approved'),
      v.literal('rejected'),
      v.literal('cancelled'),
      v.literal('expired'),
      v.literal('published')
    ),
    shareId: v.optional(v.string()),
    deliveryJson: v.optional(v.string()),
    createdAt: v.number(),
    expiresAt: v.number(),
  })
    .index('by_requestId', ['requestId'])
    .index('by_workspace_clientRequest', ['workspaceId', 'clientRequestId'])
    .index('by_workspace_session', ['workspaceId', 'sourceSessionId']),

  sessionShares: defineTable({
    shareId: v.string(),
    workspaceId: v.string(),
    rootSessionId: v.string(),
    publisherUserId: v.string(),
    status: v.union(v.literal('draft'), v.literal('active'), v.literal('revoked')),
    revision: v.number(),
    credentialVersion: v.number(),
    credentialHash: v.optional(v.string()),
    currentDeploymentId: v.optional(v.string()),
    pendingDeploymentId: v.optional(v.string()),
    title: v.string(),
    totalBytes: v.number(),
    conversationCount: v.number(),
    sourceIdsJson: v.string(),
    selectedSourceIds: v.array(v.string()),
    manifestJson: v.string(),
    createdAt: v.number(),
    updatedAt: v.number(),
  })
    .index('by_shareId', ['shareId'])
    .index('by_workspace', ['workspaceId'])
    .index('by_workspace_rootSession', ['workspaceId', 'rootSessionId'])
    .index('by_pendingDeployment', ['pendingDeploymentId']),

  // --- M2 Full E2EE Tables ---
  e2eeWorkspaces: defineTable({
    workspaceId: v.string(),
    name: v.optional(v.string()),
    slug: v.optional(v.string()),
    ownerAccountId: v.optional(v.string()),
    createRequestId: v.optional(v.string()),
    contentMode: v.union(v.literal('ordinary'), v.literal('e2ee')),
    contentModeVersion: v.number(),
    genesisHash: v.optional(v.string()),
    genesisRecordHex: v.optional(v.string()),
    ledgerHeadHash: v.optional(v.string()),
    ledgerLength: v.number(),
    createdAt: v.number(),
  })
    .index('by_workspaceId', ['workspaceId'])
    .index('by_owner_requestId', ['ownerAccountId', 'createRequestId']),

  e2eeWorkspaceMemberships: defineTable({
    workspaceId: v.string(),
    accountId: v.string(),
    role: v.union(v.literal('owner'), v.literal('admin'), v.literal('member'), v.literal('guest')),
    displayName: v.optional(v.string()),
    email: v.optional(v.string()),
    createdAt: v.number(),
  })
    .index('by_account', ['accountId'])
    .index('by_workspace', ['workspaceId'])
    .index('by_workspace_account', ['workspaceId', 'accountId']),

  e2eeDeviceCredentials: defineTable({
    workspaceId: v.string(),
    accountId: v.string(),
    credentialHash: v.string(),
    signingPublicKey: v.optional(v.string()),
    machineId: v.optional(v.string()),
    kind: v.union(v.literal('personal'), v.literal('machine')),
    revokedAt: v.optional(v.number()),
    createdAt: v.number(),
  })
    .index('by_workspace_credHash', ['workspaceId', 'credentialHash'])
    .index('by_workspace_machine', ['workspaceId', 'machineId'])
    .index('by_workspace', ['workspaceId']),

  e2eeCreateRateLimits: defineTable({
    accountId: v.string(),
    createdAt: v.number(),
  }).index('by_account_time', ['accountId', 'createdAt']),

  e2eeLedgerRecords: defineTable({
    workspaceId: v.string(),
    genesisHash: v.string(),
    position: v.number(),
    requestId: v.optional(v.string()),
    recordHash: v.string(),
    recordHex: v.string(),
    createdAt: v.number(),
  })
    .index('by_workspace_position', ['workspaceId', 'position'])
    .index('by_workspace_requestId', ['workspaceId', 'requestId']),

  e2eeDeviceProfiles: defineTable({
    workspaceId: v.string(),
    userId: v.string(),
    deviceKeyHex: v.string(),
    label: v.string(),
    platform: v.optional(v.string()),
    profileJson: v.optional(v.string()),
    updatedAt: v.number(),
  })
    .index('by_workspace', ['workspaceId'])
    .index('by_workspace_device', ['workspaceId', 'deviceKeyHex']),

  e2eeKeyMailboxSlots: defineTable({
    workspaceId: v.string(),
    genesisHash: v.string(),
    epoch: v.number(),
    recipientHex: v.string(),
    repairRevision: v.number(),
    reportedRevision: v.optional(v.number()),
    status: v.optional(
      v.union(
        v.literal('NeedsEnvelope'),
        v.literal('EnvelopeStored'),
        v.literal('InstallationReported'),
        v.literal('Ineligible'),
        v.literal('Obsolete')
      )
    ),
    updatedAt: v.number(),
  }).index('by_slot', ['workspaceId', 'genesisHash', 'epoch', 'recipientHex']),

  e2eeKeyMailboxEnvelopes: defineTable({
    workspaceId: v.string(),
    genesisHash: v.string(),
    epoch: v.number(),
    senderHex: v.string(),
    recipientHex: v.string(),
    deliveryId: v.string(),
    digestHex: v.string(),
    frameHex: v.string(),
    revision: v.number(),
    rejected: v.boolean(),
    createdAt: v.number(),
  })
    .index('by_delivery', ['workspaceId', 'genesisHash', 'epoch', 'senderHex', 'deliveryId'])
    .index('by_workspace_deliveryId', ['workspaceId', 'deliveryId'])
    .index('by_recipient', ['workspaceId', 'genesisHash', 'epoch', 'recipientHex']),

  e2eeEpochStaging: defineTable({
    workspaceId: v.string(),
    genesisHash: v.string(),
    epoch: v.number(),
    commitmentHex: v.string(),
    recordHashHex: v.string(),
    signerHex: v.string(),
    payloadJson: v.string(),
    createdAt: v.number(),
  }).index('by_key', ['workspaceId', 'genesisHash', 'epoch', 'commitmentHex', 'recordHashHex']),

  e2eeJoinSessions: defineTable({
    workspaceId: v.string(),
    pairingSessionId: v.string(),
    accountId: v.string(),
    genesisHash: v.string(),
    signingPublicKey: v.string(),
    credentialHash: v.string(),
    requestHex: v.string(),
    status: v.union(
      v.literal('pending'),
      v.literal('cancelled'),
      v.literal('admitting'),
      v.literal('admitted'),
      v.literal('conflict'),
      v.literal('published')
    ),
    publisher: v.optional(v.string()),
    invitationHex: v.optional(v.string()),
    createdAt: v.number(),
    updatedAt: v.number(),
  }).index('by_workspace_session', ['workspaceId', 'pairingSessionId']),

  e2eeAccountPairings: defineTable({
    requestId: v.string(),
    accountId: v.string(),
    lookupId: v.string(),
    requestHex: v.string(),
    requestTagHex: v.string(),
    direction: v.union(v.literal('requester-shows'), v.literal('approver-shows')),
    deviceName: v.string(),
    approximateLocation: v.optional(v.string()),
    status: v.union(
      v.literal('pending'),
      v.literal('approved'),
      v.literal('declined'),
      v.literal('expired')
    ),
    workspacesJson: v.string(),
    approvalsJson: v.string(),
    requestedAt: v.number(),
    expiresAt: v.number(),
  })
    .index('by_account', ['accountId'])
    .index('by_lookupId', ['lookupId'])
    .index('by_account_lookup', ['accountId', 'lookupId'])
    .index('by_account_requestId', ['accountId', 'requestId']),

  e2eeAutomaticPairings: defineTable({
    pairingId: v.string(),
    accountId: v.string(),
    contextJson: v.string(),
    state: v.union(
      v.literal('pending'),
      v.literal('approved'),
      v.literal('declined'),
      v.literal('cancelled')
    ),
    commitmentJson: v.optional(v.string()),
    requesterKey: v.optional(v.string()),
    revealJson: v.optional(v.string()),
    expiresAt: v.number(),
    updatedAt: v.number(),
  })
    .index('by_account', ['accountId'])
    .index('by_account_pairingId', ['accountId', 'pairingId']),

  e2eeMemberInvitations: defineTable({
    workspaceId: v.string(),
    token: v.string(),
    mode: v.union(v.literal('email'), v.literal('link')),
    recipientEmail: v.optional(v.string()),
    offerJson: v.string(),
    revoked: v.boolean(),
    expiresAt: v.number(),
    createdAt: v.number(),
  })
    .index('by_token', ['token'])
    .index('by_workspace', ['workspaceId']),

  e2eeMemberRequests: defineTable({
    requestId: v.string(),
    workspaceId: v.string(),
    accountId: v.string(),
    token: v.string(),
    keyPackageHex: v.string(),
    signingPublicKey: v.string(),
    source: v.union(v.literal('email'), v.literal('link')),
    state: v.union(
      v.literal('pending'),
      v.literal('admitting'),
      v.literal('committed'),
      v.literal('rejected'),
      v.literal('cancelled')
    ),
    applicantName: v.string(),
    applicantEmail: v.string(),
    offerJson: v.string(),
    requestMac: v.optional(v.string()),
    expiresAt: v.number(),
    createdAt: v.number(),
    updatedAt: v.number(),
  })
    .index('by_workspace', ['workspaceId'])
    .index('by_workspace_requestId', ['workspaceId', 'requestId'])
    .index('by_token_account', ['token', 'accountId']),

  e2eeMachinePairingSessions: defineTable({
    workspaceId: v.string(),
    pairingSessionId: v.string(),
    accountId: v.string(),
    tokenHash: v.string(),
    offerJson: v.string(),
    status: v.union(
      v.literal('pending'),
      v.literal('claimed'),
      v.literal('admitting'),
      v.literal('admitted'),
      v.literal('conflict'),
      v.literal('cancelled'),
      v.literal('expired'),
      v.literal('ready')
    ),
    materialJson: v.optional(v.string()),
    claimMac: v.optional(v.string()),
    noAdmissionReserved: v.boolean(),
    locationJson: v.optional(v.string()),
    expiresAt: v.number(),
    createdAt: v.number(),
    updatedAt: v.number(),
  })
    .index('by_workspace_session', ['workspaceId', 'pairingSessionId'])
    .index('by_sessionId', ['pairingSessionId']),

  e2eeMachineSharingHeads: defineTable({
    workspaceId: v.string(),
    genesisHash: v.string(),
    machineId: v.string(),
    ownerMembershipId: v.string(),
    generation: v.string(),
    status: v.union(v.literal('active'), v.literal('removed')),
    revision: v.number(),
    digest: v.optional(v.string()),
    updatedAt: v.number(),
  })
    .index('by_workspace', ['workspaceId'])
    .index('by_scope', ['workspaceId', 'genesisHash', 'machineId', 'ownerMembershipId', 'generation']),

  e2eeMachineSharingVersions: defineTable({
    workspaceId: v.string(),
    genesisHash: v.string(),
    machineId: v.string(),
    ownerMembershipId: v.string(),
    generation: v.string(),
    revision: v.number(),
    digest: v.string(),
    previousDigest: v.optional(v.string()),
    requestId: v.string(),
    frameHex: v.string(),
    createdAt: v.number(),
  })
    .index('by_scope_revision', [
      'workspaceId',
      'genesisHash',
      'machineId',
      'ownerMembershipId',
      'generation',
      'revision',
    ])
    .index('by_scope_requestId', [
      'workspaceId',
      'genesisHash',
      'machineId',
      'ownerMembershipId',
      'generation',
      'requestId',
    ]),

  e2eeRecoveryVaultEntries: defineTable({
    accountId: v.string(),
    vaultId: v.string(),
    entryId: v.string(),
    revision: v.number(),
    ciphertextHex: v.string(),
    createdAt: v.number(),
  })
    .index('by_account_vault_entry', ['accountId', 'vaultId', 'entryId'])
    .index('by_account_vault', ['accountId', 'vaultId']),

  e2eeRecoveryVaultIndex: defineTable({
    accountId: v.string(),
    vaultId: v.string(),
    entryId: v.string(),
    revision: v.number(),
    digestHex: v.string(),
    ciphertextHex: v.string(),
    referencedEntryIds: v.array(v.string()),
    replacingVaultId: v.optional(v.string()),
    updatedAt: v.number(),
  })
    .index('by_account', ['accountId'])
    .index('by_account_vault', ['accountId', 'vaultId']),

  accountSecurityEvents: defineTable({
    accountId: v.string(),
    eventId: v.string(),
    kind: v.union(
      v.literal('vault_replacement_reserved'),
      v.literal('vault_replacement_finished'),
      v.literal('personal_device_recovered')
    ),
    occurredAt: v.number(),
  }).index('by_account_time', ['accountId', 'occurredAt']),
});
