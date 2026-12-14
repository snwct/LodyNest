import crypto from 'node:crypto';
import type http from 'node:http';
import type { Duplex } from 'node:stream';
import {
  acceptWebSocketUpgrade,
  type MinimalWebSocket,
} from '../../mesh-transport/src/index.ts';
import type { MeshWebBridgeHandler } from './center-server.ts';
import {
  resolveMeshSessionControlTimeoutMs,
  type LocalDataPlaneHandle,
} from './local-cli-bridge.ts';
import type { WebSessionRow } from './storage.ts';

export interface UnifiedWorkspaceRoute {
  logicalId: string;
  realWorkspaceId: string;
  hostDeviceId: string;
  hostDeviceName: string;
  machineId: string | null;
  name: string;
  slug: string;
  role: string;
  originKind: 'local' | 'own-remote' | 'shared-with-me';
  cliOnline: boolean;
  replicaAvailable: boolean;
  readOnly: boolean;
}

export interface OfflineReplicaSessionView {
  resourceId: string;
  workspaceId: string;
  sessionId: string;
  title: string;
  workspaceDisplayName: string;
  messages: Array<{ turnId: string; role: string; text: string; createdAt: number }>;
  attachments: Array<{ attachmentId: string; mimeType: string; resourceUrl?: string; bytes: Uint8Array }>;
}

export interface MeshUnifiedIpcController {
  getLocalDeviceId(): string;
  getLocalAccountId(): string;
  getLocalUserId?(): Promise<string | null>;
  getUnifiedWorkspaceRoutes(): Promise<UnifiedWorkspaceRoute[]>;
  getHostCliState(hostDeviceId: string): Promise<{
    ok: boolean;
    machineId: string | null;
    cliOnline: boolean;
    version?: string;
    pid?: number;
    homeDir?: string;
  }>;
  openLocalDataPlane(
    onFrame: (frame: Record<string, unknown>) => void,
    onStatus?: (connected: boolean) => void
  ): LocalDataPlaneHandle | null;
  sendLocalSessionControl(
    request: Record<string, unknown>,
    onResponse?: (chunk: Record<string, unknown>) => void
  ): Promise<Record<string, unknown>>;
  sendLocalAutomationControl(request: Record<string, unknown>): Promise<Record<string, unknown>>;
  sendLocalMachineRpc(request: Record<string, unknown>): Promise<Record<string, unknown>>;
  sendLocalProjectControl(request: Record<string, unknown>): Promise<Record<string, unknown>>;
  sendRemoteRpc<T = unknown>(input: {
    targetDeviceId: string;
    method: string;
    params: unknown;
    onProgress?: (data: unknown, seq: number) => void;
    timeoutMs?: number;
  }): Promise<T>;
  onRemoteDataPlaneEvent(
    listener: (remoteDeviceId: string, payload: unknown) => void
  ): () => void;
  readOfflineReplicasForDevice?(
    hostDeviceId: string,
    workspaceId?: string
  ): Promise<OfflineReplicaSessionView[]>;
  /** Validates a live Web session against persistent SQLite state (maxAge, idleTimeout, cross-process revocation/disable). */
  validateWebSession?(sessionId: string, options?: { touch?: boolean }): boolean;
}

export function encodeLogicalMeshWorkspaceId(
  hostDeviceId: string,
  realWorkspaceId: string
): string {
  return `mesh:${hostDeviceId.slice(0, 12)}:${realWorkspaceId}`;
}

export function decodeLogicalMeshWorkspaceId(
  logicalId: string
): { hostDeviceIdPrefix: string; realWorkspaceId: string } | null {
  if (!logicalId.startsWith('mesh:')) return null;
  const firstColon = logicalId.indexOf(':');
  const secondColon = logicalId.indexOf(':', firstColon + 1);
  if (secondColon === -1) return null;
  const hostDeviceIdPrefix = logicalId.slice(firstColon + 1, secondColon);
  const realWorkspaceId = logicalId.slice(secondColon + 1);
  if (!hostDeviceIdPrefix || !realWorkspaceId) return null;
  return { hostDeviceIdPrefix, realWorkspaceId };
}

const DISABLED_WEB_IPC_PREFIXES = [
  'terminal.',
  'publicBrowser.',
  'updater.',
  'e2ee.',
  'auth.',
  'storageGuard.',
  'syncLogs.',
];

const DISABLED_WEB_IPC_EXACT = new Set([
  'localProjects.selectDirectory',
  'app.revealLocalPath',
  'app.openInIde',
  'app.relaunchForNativeEngine',
  'app.relaunchForAppServerCutover',
  'app.revealTodayWindow',
  'app.updateTodayCompanion',
  'app.setActiveTodayWorkspace',
  'app.prepareDetachedPanelWindow',
  'app.updateDetachedPanelWindow',
  'app.setWindowWarmup',
  'app.setPreventSleepEnabled',
  'app.setGlobalShortcutsSuspended',
]);

export function isDisabledWebIpcChannel(channel: string): boolean {
  if (DISABLED_WEB_IPC_EXACT.has(channel)) return true;
  return DISABLED_WEB_IPC_PREFIXES.some((prefix) => channel.startsWith(prefix));
}

const DISABLED_MACHINE_RPC_PREFIXES = ['terminal/', 'terminal.', 'session/preview-'];

function isDisabledMachineRpcMethod(method: string): boolean {
  const lower = method.toLowerCase();
  return DISABLED_MACHINE_RPC_PREFIXES.some((p) => lower.startsWith(p.toLowerCase()));
}

const LOCAL_PROJECT_NO_WORKSPACE_ID_TYPES = new Set([
  'local-project/list',
  'local-project/list-roots',
  'local-project/add',
  'worktree/list-files',
  'worktree/read-file',
]);

function normalizeLocalUserId(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return 'local:default';
  return trimmed.startsWith('local:') ? trimmed : `local:${trimmed}`;
}

interface MintedResourceEntry {
  sessionId: string;
  hostDeviceId: string;
  mimeType: string;
  bytes: Uint8Array;
  expiresAt: number;
}

interface ConnectedWebClient {
  clientId: string;
  sessionId: string;
  isInProcess?: boolean;
  ws?: MinimalWebSocket;
  onPush?: (channel: string, payload: unknown) => void;
  loroSubscribed: boolean;
  cliSubscribed: boolean;
  // localPeerId -> logicalWorkspaceId (for synthesized detach on socket close)
  localPeers: Map<string, { logicalWorkspaceId: string; realWorkspaceId: string }>;
  // remotePeerKey (`${hostDeviceId}:${peerId}`) -> route info
  remotePeers: Map<string, { hostDeviceId: string; peerId: string; logicalWorkspaceId: string; realWorkspaceId: string }>;
}

export interface MeshInProcessClientHandle {
  invoke(channel: string, args?: unknown[]): Promise<unknown>;
  send(channel: string, payload: unknown): Promise<void>;
  dispose(): void;
}

const MAX_MINTED_RESOURCES = 512;
const RESOURCE_TOKEN_TTL_MS = 15 * 60 * 1000;
const WS_SESSION_SWEEP_INTERVAL_MS = 5_000;

/** Strict safe inline MIME allowlist for `/web/v1/resource/*` (explicitly excludes HTML, SVG, JS, XML). */
const SAFE_INLINE_RESOURCE_MIME_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'image/avif',
  'text/plain',
  'application/pdf',
  'application/json',
]);

function normalizeResourceContentHeaders(rawMime: string): {
  contentType: string;
  forceAttachment: boolean;
} {
  const baseMime = (rawMime || '').split(';')[0]!.trim().toLowerCase();
  if (
    SAFE_INLINE_RESOURCE_MIME_TYPES.has(baseMime) ||
    baseMime.startsWith('audio/') ||
    baseMime.startsWith('video/')
  ) {
    return {
      contentType: baseMime === 'text/plain' ? 'text/plain; charset=utf-8' : baseMime,
      forceAttachment: false,
    };
  }
  return {
    contentType: 'application/octet-stream',
    forceAttachment: true,
  };
}

/**
 * Authenticated WebSocket virtual-IPC & Data Plane v7 bridge for LodyNest Web.
 *
 * Routes browser requests across:
 * - Local host A's running CLI daemon (`dataPlaneSocketPath`, `/session-control`, `/machine-rpc`, `/local-project-control`)
 * - Remote Mesh peers B/C via `MeshPeerRouter` E2EE tunnels (preserving MeshGrant & freshness enforcement)
 * - Offline `K_session` encrypted replicas when a peer is offline (read-only)
 *
 * Explicitly disables `terminal.*`, `publicBrowser.*`, and Electron-only OS IPCs (Fail-Closed).
 */
export class MeshWebBridge implements MeshWebBridgeHandler {
  private readonly controller: MeshUnifiedIpcController;
  private readonly clients = new Map<string, ConnectedWebClient>();
  private readonly clientsBySession = new Map<string, Set<ConnectedWebClient>>();
  private readonly routesCache = new Map<string, UnifiedWorkspaceRoute>();
  private readonly resources = new Map<string, MintedResourceEntry>();
  private localDataPlane: LocalDataPlaneHandle | null = null;
  private localDataPlaneConnected = false;
  private lastPushedDataPlaneReady: boolean | null = null;
  private unsubRemoteDataPlane: (() => void) | null = null;
  private sessionSweepTimer: ReturnType<typeof setInterval> | null = null;

  constructor(controller: MeshUnifiedIpcController) {
    this.controller = controller;
    this.unsubRemoteDataPlane = this.controller.onRemoteDataPlaneEvent((remoteDeviceId, payload) => {
      this.handleRemoteDataPlaneEvent(remoteDeviceId, payload);
    });
    if (typeof this.controller.validateWebSession === 'function') {
      this.sessionSweepTimer = setInterval(() => {
        this.sweepExpiredOrRevokedWebClients();
      }, WS_SESSION_SWEEP_INTERVAL_MS);
      this.sessionSweepTimer.unref();
    }
  }

  private ensureClientSessionStillValid(client: ConnectedWebClient, touch: boolean): boolean {
    if (client.isInProcess || !this.controller.validateWebSession) return true;
    const ok = this.controller.validateWebSession(client.sessionId, { touch });
    if (!ok) {
      client.ws?.close(4001, 'session_revoked_or_expired');
      this.cleanupClient(client);
      return false;
    }
    return true;
  }

  private sweepExpiredOrRevokedWebClients(): void {
    if (!this.controller.validateWebSession) return;
    for (const client of [...this.clients.values()]) {
      if (client.isInProcess) continue;
      this.ensureClientSessionStillValid(client, false);
    }
  }

  get activeConnectionCount(): number {
    let count = 0;
    for (const c of this.clients.values()) {
      if (!c.isInProcess) count += 1;
    }
    return count;
  }

  /**
   * Attaches a trusted in-process client (e.g. Electron Desktop Main forwarding
   * remote `mesh:*` workspace IPCs) onto the exact same unified Mesh Data Plane v7
   * & RPC router without going through Web cookies or closing when Web is disabled.
   */
  attachInProcessClient(
    onPush: (channel: string, payload: unknown) => void
  ): MeshInProcessClientHandle {
    const clientId = `ipc_${crypto.randomBytes(8).toString('hex')}`;
    const client: ConnectedWebClient = {
      clientId,
      sessionId: `inproc:${clientId}`,
      isInProcess: true,
      onPush,
      loroSubscribed: false,
      cliSubscribed: false,
      localPeers: new Map(),
      remotePeers: new Map(),
    };
    this.clients.set(clientId, client);
    return {
      invoke: async (channel: string, args: unknown[] = []) =>
        await this.handleIpcInvoke(client, channel, args),
      send: async (channel: string, payload: unknown) =>
        await this.handleIpcSend(client, channel, payload),
      dispose: () => {
        this.cleanupClient(client);
      },
    };
  }

  mintResourceToken(input: {
    sessionId: string;
    hostDeviceId: string;
    mimeType: string;
    bytes: Uint8Array;
  }): string {
    const now = Date.now();
    if (this.resources.size >= MAX_MINTED_RESOURCES) {
      for (const [k, v] of this.resources) {
        if (now >= v.expiresAt) this.resources.delete(k);
      }
      if (this.resources.size >= MAX_MINTED_RESOURCES) {
        const oldest = this.resources.keys().next().value;
        if (oldest) this.resources.delete(oldest);
      }
    }
    const token = crypto.randomBytes(24).toString('base64url');
    this.resources.set(token, {
      sessionId: input.sessionId,
      hostDeviceId: input.hostDeviceId,
      mimeType: input.mimeType || 'application/octet-stream',
      bytes: input.bytes,
      expiresAt: now + RESOURCE_TOKEN_TTL_MS,
    });
    return `/web/v1/resource/${encodeURIComponent(input.hostDeviceId)}/${encodeURIComponent(token)}`;
  }

  async handleResourceRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    session: WebSessionRow
  ): Promise<void> {
    const url = new URL(req.url ?? '/', 'https://localhost');
    const rest = url.pathname.slice('/web/v1/resource/'.length).split('/');
    const hostDeviceId = decodeURIComponent(rest[0] ?? '');
    const token = decodeURIComponent(rest[1] ?? '');
    const entry = this.resources.get(token);
    if (
      !entry ||
      Date.now() >= entry.expiresAt ||
      entry.sessionId !== session.sessionId ||
      entry.hostDeviceId !== hostDeviceId
    ) {
      const body = JSON.stringify({ error: 'resource_not_found' });
      res.writeHead(404, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(body),
        'Cache-Control': 'no-store',
      });
      res.end(body);
      return;
    }
    const { contentType, forceAttachment } = normalizeResourceContentHeaders(entry.mimeType);
    res.writeHead(200, {
      'Content-Type': contentType,
      'Content-Length': entry.bytes.byteLength,
      'Cache-Control': 'private, no-store',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox",
      ...(forceAttachment ? { 'Content-Disposition': 'attachment' } : {}),
    });
    res.end(Buffer.from(entry.bytes));
  }

  handleUpgrade(
    req: http.IncomingMessage,
    socket: Duplex,
    head: Buffer,
    session: WebSessionRow
  ): void {
    const ws = acceptWebSocketUpgrade(req, socket, head);
    if (!ws) return;

    const clientId = `wc_${crypto.randomBytes(8).toString('hex')}`;
    const client: ConnectedWebClient = {
      clientId,
      sessionId: session.sessionId,
      ws,
      loroSubscribed: false,
      cliSubscribed: false,
      localPeers: new Map(),
      remotePeers: new Map(),
    };
    this.clients.set(clientId, client);
    let sessionSet = this.clientsBySession.get(session.sessionId);
    if (!sessionSet) {
      sessionSet = new Set();
      this.clientsBySession.set(session.sessionId, sessionSet);
    }
    sessionSet.add(client);

    ws.on('error', () => {
      // Handled via close
    });
    ws.on('message', (data: string | Buffer, isBinary: boolean) => {
      if (isBinary || typeof data !== 'string') return;
      void this.handleClientMessage(client, data).catch(() => {});
    });
    ws.on('close', () => {
      this.cleanupClient(client);
    });

    this.pushToClient(client, 'mesh.bridgeReady', {
      clientId,
      sessionId: session.sessionId,
      localDeviceId: this.controller.getLocalDeviceId(),
    });
  }

  disconnectSessions(sessionIds: readonly string[], reason = 'session_revoked'): void {
    for (const sid of sessionIds) {
      // Purge any resource tokens minted for this session
      for (const [token, entry] of [...this.resources.entries()]) {
        if (entry.sessionId === sid) this.resources.delete(token);
      }
      const set = this.clientsBySession.get(sid);
      if (!set) continue;
      for (const client of [...set]) {
        client.ws?.close(4001, reason);
        this.cleanupClient(client);
      }
    }
  }

  /** Closes all browser WebSocket sessions (e.g. when Web is disabled) while preserving Desktop in-process clients. */
  closeAll(): void {
    for (const client of [...this.clients.values()]) {
      if (client.isInProcess) continue;
      client.ws?.close(4001, 'web_disabled');
      this.cleanupClient(client);
    }
    this.resources.clear();
  }

  dispose(): void {
    if (this.sessionSweepTimer) {
      clearInterval(this.sessionSweepTimer);
      this.sessionSweepTimer = null;
    }
    for (const client of [...this.clients.values()]) {
      client.ws?.close(1001, 'web_bridge_shutdown');
      this.cleanupClient(client);
    }
    this.localDataPlane?.close();
    this.localDataPlane = null;
    this.localDataPlaneConnected = false;
    this.resources.clear();
    this.unsubRemoteDataPlane?.();
    this.unsubRemoteDataPlane = null;
  }

  private cleanupClient(client: ConnectedWebClient): void {
    if (!this.clients.has(client.clientId)) return;
    this.clients.delete(client.clientId);
    const set = this.clientsBySession.get(client.sessionId);
    if (set) {
      set.delete(client);
      if (set.size === 0) this.clientsBySession.delete(client.sessionId);
    }
    // Synthesize Data Plane detach for local peers owned by this client
    for (const [peerId, info] of client.localPeers) {
      if (this.localDataPlane?.isConnected()) {
        this.localDataPlane.send({
          protocolVersion: 7,
          type: 'detach',
          workspaceId: info.realWorkspaceId,
          peerId,
        });
      }
    }
    client.localPeers.clear();
    // Synthesize remote Data Plane detach for remote peers owned by this client
    for (const info of client.remotePeers.values()) {
      void this.controller
        .sendRemoteRpc({
          targetDeviceId: info.hostDeviceId,
          method: 'cli/data-plane/close',
          params: { workspaceId: info.realWorkspaceId, peerId: info.peerId },
          timeoutMs: 5_000,
        })
        .catch(() => {});
    }
    client.remotePeers.clear();
  }

  private safeSend(ws: MinimalWebSocket, obj: unknown): void {
    if (!ws.isOpen) return;
    try {
      ws.sendText(JSON.stringify(obj));
    } catch {
      // Ignore send failure; close listener cleans up
    }
  }

  private pushToClient(client: ConnectedWebClient, channel: string, payload: unknown): void {
    if (client.onPush) {
      try {
        client.onPush(channel, payload);
      } catch {
        // Ignore listener errors
      }
      return;
    }
    if (client.ws) {
      this.safeSend(client.ws, { t: 'ipc_push', channel, payload });
    }
  }

  private isDataPlaneReady(): boolean {
    if (this.localDataPlane?.isConnected() || this.localDataPlaneConnected) {
      return true;
    }
    const localDeviceId = this.controller.getLocalDeviceId();
    for (const route of this.routesCache.values()) {
      if (route.hostDeviceId !== localDeviceId && route.cliOnline) {
        return true;
      }
    }
    return false;
  }

  private broadcastDataPlaneReadinessIfChanged(): void {
    const ready = this.isDataPlaneReady();
    if (this.lastPushedDataPlaneReady === ready) return;
    this.lastPushedDataPlaneReady = ready;
    for (const client of this.clients.values()) {
      if (client.loroSubscribed) {
        this.pushToClient(client, 'loro.status', ready);
      }
    }
  }

  private ensureLocalDataPlane(): LocalDataPlaneHandle | null {
    if (this.localDataPlane) return this.localDataPlane;
    this.localDataPlane = this.controller.openLocalDataPlane(
      (frame) => {
        for (const client of this.clients.values()) {
          if (!client.loroSubscribed) continue;
          const peerId = typeof frame.peerId === 'string' ? frame.peerId : null;
          if (peerId && !client.localPeers.has(peerId)) continue;
          this.pushToClient(client, 'loro.event', frame);
        }
      },
      (connected) => {
        this.localDataPlaneConnected = connected;
        this.broadcastDataPlaneReadinessIfChanged();
      }
    );
    return this.localDataPlane;
  }

  private handleRemoteDataPlaneEvent(remoteDeviceId: string, rawPayload: unknown): void {
    if (!rawPayload || typeof rawPayload !== 'object') return;
    const payload = rawPayload as {
      kind?: string;
      frame?: Record<string, unknown>;
      connected?: boolean;
      workspaceId?: string;
      peerId?: string;
      sessions?: unknown[];
    };

    if (payload.kind === 'status') {
      for (const client of this.clients.values()) {
        if (!client.loroSubscribed) continue;
        const hasRemote = [...client.remotePeers.values()].some(
          (rp) => rp.hostDeviceId === remoteDeviceId
        );
        if (hasRemote) {
          this.pushToClient(client, 'loro.status', Boolean(payload.connected));
        }
      }
      return;
    }

    if (payload.kind === 'projected-meta' && typeof payload.workspaceId === 'string') {
      const logicalId = encodeLogicalMeshWorkspaceId(remoteDeviceId, payload.workspaceId);
      for (const client of this.clients.values()) {
        if (!client.loroSubscribed) continue;
        this.pushToClient(client, 'mesh.projectedMeta', {
          workspaceId: logicalId,
          peerId: payload.peerId,
          sessions: payload.sessions ?? [],
        });
      }
      return;
    }

    if (payload.kind === 'frame' && payload.frame && typeof payload.frame === 'object') {
      const frame = payload.frame;
      const realWsId = typeof frame.workspaceId === 'string' ? frame.workspaceId : '';
      const logicalWsId = realWsId ? encodeLogicalMeshWorkspaceId(remoteDeviceId, realWsId) : '';
      const peerId = typeof frame.peerId === 'string' ? frame.peerId : null;
      const rewrittenFrame = logicalWsId ? { ...frame, workspaceId: logicalWsId } : frame;

      for (const client of this.clients.values()) {
        if (!client.loroSubscribed) continue;
        if (peerId) {
          const key = `${remoteDeviceId}:${peerId}`;
          if (!client.remotePeers.has(key)) continue;
        }
        this.pushToClient(client, 'loro.event', rewrittenFrame);
      }
    }
  }

  private async refreshRoutesCache(): Promise<UnifiedWorkspaceRoute[]> {
    const routes = await this.controller.getUnifiedWorkspaceRoutes();
    this.routesCache.clear();
    for (const r of routes) {
      this.routesCache.set(r.logicalId, r);
    }
    this.broadcastDataPlaneReadinessIfChanged();
    return routes;
  }

  private async resolveWorkspaceRoute(
    logicalWorkspaceId: string,
    machineIdHint?: string
  ): Promise<{
    isLocal: boolean;
    hostDeviceId: string;
    realWorkspaceId: string;
    route?: UnifiedWorkspaceRoute;
  }> {
    let route = logicalWorkspaceId ? this.routesCache.get(logicalWorkspaceId) : undefined;
    if (!route && (logicalWorkspaceId || machineIdHint)) {
      await this.refreshRoutesCache();
      route = logicalWorkspaceId ? this.routesCache.get(logicalWorkspaceId) : undefined;
    }
    const localDeviceId = this.controller.getLocalDeviceId();
    if (route) {
      return {
        isLocal: route.hostDeviceId === localDeviceId,
        hostDeviceId: route.hostDeviceId,
        realWorkspaceId: route.realWorkspaceId,
        route,
      };
    }
    const decoded = logicalWorkspaceId ? decodeLogicalMeshWorkspaceId(logicalWorkspaceId) : null;
    if (decoded) {
      for (const r of this.routesCache.values()) {
        if (
          r.hostDeviceId.startsWith(decoded.hostDeviceIdPrefix) &&
          r.realWorkspaceId === decoded.realWorkspaceId
        ) {
          return {
            isLocal: r.hostDeviceId === localDeviceId,
            hostDeviceId: r.hostDeviceId,
            realWorkspaceId: r.realWorkspaceId,
            route: r,
          };
        }
      }
      throw new Error(`Unknown remote Mesh workspace: ${logicalWorkspaceId}`);
    }
    if (machineIdHint) {
      for (const r of this.routesCache.values()) {
        if (r.machineId === machineIdHint) {
          return {
            isLocal: r.hostDeviceId === localDeviceId,
            hostDeviceId: r.hostDeviceId,
            realWorkspaceId: r.realWorkspaceId,
            route: r,
          };
        }
      }
      if (!logicalWorkspaceId) {
        const localCli = await this.controller.getHostCliState(localDeviceId).catch(() => null);
        if (localCli?.machineId && localCli.machineId === machineIdHint) {
          return {
            isLocal: true,
            hostDeviceId: localDeviceId,
            realWorkspaceId: '',
          };
        }
        throw new Error(`Unknown or offline Mesh machine: ${machineIdHint}`);
      }
    }
    return {
      isLocal: true,
      hostDeviceId: localDeviceId,
      realWorkspaceId: logicalWorkspaceId,
    };
  }

  private async handleClientMessage(client: ConnectedWebClient, rawText: string): Promise<void> {
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(rawText) as Record<string, unknown>;
    } catch {
      this.ensureClientSessionStillValid(client, false);
      return;
    }

    if (msg.t === 'ping') {
      if (!this.ensureClientSessionStillValid(client, false)) {
        return;
      }
      if (client.ws) this.safeSend(client.ws, { t: 'pong', id: msg.id });
      return;
    }

    if (!this.ensureClientSessionStillValid(client, true)) {
      return;
    }

    if (msg.t === 'ipc_send' && typeof msg.channel === 'string') {
      await this.handleIpcSend(client, msg.channel, msg.payload);
      return;
    }

    if (msg.t === 'ipc_invoke' && typeof msg.id === 'string' && typeof msg.channel === 'string') {
      const args = Array.isArray(msg.args) ? msg.args : [];
      try {
        const result = await this.handleIpcInvoke(client, msg.channel, args);
        if (client.ws) this.safeSend(client.ws, { t: 'ipc_result', id: msg.id, ok: true, result });
      } catch (err) {
        if (client.ws) {
          this.safeSend(client.ws, {
            t: 'ipc_result',
            id: msg.id,
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }
    }
  }

  private async handleIpcSend(
    client: ConnectedWebClient,
    channel: string,
    payload: unknown
  ): Promise<void> {
    if (isDisabledWebIpcChannel(channel)) {
      this.pushToClient(client, 'web.policyDenied', { channel, error: 'disabled_in_web' });
      return;
    }

    if (channel === 'cli.subscribe') {
      client.cliSubscribed = true;
      const st = await this.buildCliStateForWorkspace(
        typeof (payload as { workspaceId?: unknown } | null)?.workspaceId === 'string'
          ? (payload as { workspaceId: string }).workspaceId
          : undefined
      );
      this.pushToClient(client, 'cli.state', st);
      return;
    }

    if (channel === 'loro.subscribe') {
      client.loroSubscribed = true;
      const dp = this.ensureLocalDataPlane();
      if (this.routesCache.size === 0) {
        await this.refreshRoutesCache().catch(() => []);
      }
      this.pushToClient(client, 'loro.status', dp ? this.isDataPlaneReady() : true);
      return;
    }

    if (channel === 'loro.send' && payload && typeof payload === 'object') {
      const frame = payload as Record<string, unknown>;
      const logicalWsId = typeof frame.workspaceId === 'string' ? frame.workspaceId : '';
      const peerId = typeof frame.peerId === 'string' ? frame.peerId : 'web';
      if (!logicalWsId) return;

      let resolved;
      try {
        resolved = await this.resolveWorkspaceRoute(logicalWsId);
      } catch {
        return;
      }

      if (resolved.isLocal) {
        const dp = this.ensureLocalDataPlane();
        if (!dp) return;
        if (frame.type === 'detach') {
          client.localPeers.delete(peerId);
        } else {
          client.localPeers.set(peerId, {
            logicalWorkspaceId: logicalWsId,
            realWorkspaceId: resolved.realWorkspaceId,
          });
        }
        dp.send({ ...frame, workspaceId: resolved.realWorkspaceId });
        return;
      }

      const remoteKey = `${resolved.hostDeviceId}:${peerId}`;
      if (frame.type === 'detach') {
        client.remotePeers.delete(remoteKey);
        await this.controller
          .sendRemoteRpc({
            targetDeviceId: resolved.hostDeviceId,
            method: 'cli/data-plane/close',
            params: { workspaceId: resolved.realWorkspaceId, peerId },
            timeoutMs: 5_000,
          })
          .catch(() => {});
        return;
      }

      if (!client.remotePeers.has(remoteKey)) {
        client.remotePeers.set(remoteKey, {
          hostDeviceId: resolved.hostDeviceId,
          peerId,
          logicalWorkspaceId: logicalWsId,
          realWorkspaceId: resolved.realWorkspaceId,
        });
        await this.controller
          .sendRemoteRpc({
            targetDeviceId: resolved.hostDeviceId,
            method: 'cli/data-plane/open',
            params: { workspaceId: resolved.realWorkspaceId, peerId },
            timeoutMs: 10_000,
          })
          .catch(() => {});
      }

      await this.controller
        .sendRemoteRpc({
          targetDeviceId: resolved.hostDeviceId,
          method: 'cli/data-plane/send',
          params: {
            workspaceId: resolved.realWorkspaceId,
            peerId,
            frame: { ...frame, workspaceId: resolved.realWorkspaceId, peerId },
          },
          timeoutMs: 15_000,
        })
        .catch((err) => {
          this.pushToClient(client, 'loro.event', {
            protocolVersion: 7,
            type: 'error',
            workspaceId: logicalWsId,
            peerId,
            code: 'mesh_transport_error',
            message: err instanceof Error ? err.message : String(err),
          });
        });
    }
  }

  private async buildCliStateForWorkspace(logicalWorkspaceId?: string): Promise<Record<string, unknown>> {
    let targetDeviceId = this.controller.getLocalDeviceId();
    if (logicalWorkspaceId) {
      try {
        const resolved = await this.resolveWorkspaceRoute(logicalWorkspaceId);
        targetDeviceId = resolved.hostDeviceId;
      } catch {
        // Keep local fallback
      }
    }
    const st = await this.controller.getHostCliState(targetDeviceId);
    const now = Date.now();
    const phase = st.cliOnline ? 'running' : 'offline';
    const startupStage = st.cliOnline ? 'ready' : 'bootstrap';
    const connectivity = st.cliOnline ? 'online' : 'offline';
    return {
      phase,
      desiredState: 'running',
      startupStage,
      connectivity,
      localAgentEnabled: st.cliOnline,
      updatedAtMs: now,
      preventSleepEnabled: false,
      ...(st.homeDir ? { homeDir: st.homeDir } : {}),
      runtime: st.machineId
        ? {
            schemaVersion: 1,
            phase,
            startupStage,
            connectivity,
            machineId: st.machineId,
            cliVersion: st.version ?? 'lodynest-mesh',
            version: st.version ?? 'lodynest-mesh',
            pid: st.pid ?? 0,
            updatedAtMs: now,
            issues: [],
            ...(st.homeDir ? { homeDir: st.homeDir } : {}),
          }
        : null,
    };
  }

  private async handleIpcInvoke(
    client: ConnectedWebClient,
    channel: string,
    args: unknown[]
  ): Promise<unknown> {
    if (isDisabledWebIpcChannel(channel)) {
      throw new Error(`Channel "${channel}" is disabled in LodyNest Web`);
    }

    // 1. Platform & unified multi-device workspace catalog
    if (channel === 'localPlatform.getSnapshot') {
      const routes = await this.refreshRoutesCache();
      const primary = routes[0];
      if (!primary) return null;
      const catalogUserId = await this.controller.getLocalUserId?.().catch(() => null);
      const userId = normalizeLocalUserId(catalogUserId || this.controller.getLocalAccountId());
      return {
        userId,
        workspace: {
          workspaceId: primary.logicalId,
          name: primary.name,
          slug: primary.slug,
          role: primary.role,
        },
        workspaces: routes,
      };
    }

    if (channel === 'mesh.listWorkspaces') {
      return await this.refreshRoutesCache();
    }

    if (channel === 'mesh.getOfflineReplicas') {
      const input = (args[0] ?? {}) as { hostDeviceId?: string; workspaceId?: string };
      if (!this.controller.readOfflineReplicasForDevice || !input.hostDeviceId) {
        return { sessions: [] };
      }
      const sessions = await this.controller.readOfflineReplicasForDevice(
        input.hostDeviceId,
        input.workspaceId
      );
      return {
        sessions: sessions.map((s) => ({
          resourceId: s.resourceId,
          workspaceId: s.workspaceId,
          sessionId: s.sessionId,
          title: s.title,
          workspaceDisplayName: s.workspaceDisplayName,
          messages: s.messages,
          attachments: s.attachments.map((a) => ({
            attachmentId: a.attachmentId,
            mimeType: a.mimeType,
            resourceUrl: this.mintResourceToken({
              sessionId: client.sessionId,
              hostDeviceId: input.hostDeviceId!,
              mimeType: a.mimeType,
              bytes: a.bytes,
            }),
          })),
        })),
      };
    }

    // 2. CLI & Loro Data Plane status
    if (channel === 'cli.getState') {
      const arg = (args[0] ?? {}) as { workspaceId?: string };
      return await this.buildCliStateForWorkspace(
        typeof arg?.workspaceId === 'string' ? arg.workspaceId : undefined
      );
    }

    if (channel === 'loro.isConnected') {
      const dp = this.ensureLocalDataPlane();
      if (this.routesCache.size === 0) {
        await this.refreshRoutesCache().catch(() => []);
      }
      return dp ? this.isDataPlaneReady() : true;
    }

    // 3. Session Control & Automations
    if (channel === 'sessionControl.send') {
      const payload = (args[0] ?? {}) as {
        requestId?: string;
        message?: Record<string, unknown>;
      };
      const requestId = String(payload.requestId ?? crypto.randomUUID());
      const message = (payload.message ?? {}) as Record<string, unknown>;
      const logicalWsId = String(message.workspaceId ?? '');
      const resolved = await this.resolveWorkspaceRoute(logicalWsId);
      const unwrappedMsg = { ...message, workspaceId: resolved.realWorkspaceId };
      if (resolved.isLocal) {
        return await this.controller.sendLocalSessionControl(unwrappedMsg, (response) => {
          this.pushToClient(client, 'sessionControl.response', { requestId, response });
        });
      }
      return await this.controller.sendRemoteRpc({
        targetDeviceId: resolved.hostDeviceId,
        method: 'cli/session-control/send',
        params: { workspaceId: resolved.realWorkspaceId, message: unwrappedMsg },
        onProgress: (chunk) => {
          this.pushToClient(client, 'sessionControl.response', { requestId, response: chunk });
        },
        timeoutMs: resolveMeshSessionControlTimeoutMs(unwrappedMsg),
      });
    }

    if (channel === 'sessionControl.automation') {
      const input = (args[0] ?? {}) as {
        workspaceId?: string;
        machineId?: string;
        sessionId?: string;
        command?: Record<string, unknown>;
      };
      const rawCommand = (input.command ?? {}) as Record<string, unknown>;
      const cmdType = String(rawCommand.type ?? '');
      const effectiveSessionId =
        typeof input.sessionId === 'string' && input.sessionId.trim()
          ? input.sessionId.trim()
          : typeof rawCommand.sessionId === 'string' && rawCommand.sessionId.trim()
            ? rawCommand.sessionId.trim()
            : undefined;
      const daemonCommand: Record<string, unknown> =
        cmdType === 'cancel' || cmdType === 'show'
          ? { ...rawCommand }
          : {
              ...rawCommand,
              ...(effectiveSessionId ? { sessionId: effectiveSessionId } : {}),
            };
      if (cmdType === 'cancel' || cmdType === 'show') {
        delete daemonCommand.sessionId;
      }
      const resolved = await this.resolveWorkspaceRoute(
        String(input.workspaceId ?? ''),
        typeof input.machineId === 'string' ? input.machineId : undefined
      );
      const dispatchAutomation = async (
        commandPayload: Record<string, unknown>
      ): Promise<Record<string, unknown>> =>
        (resolved.isLocal
          ? await this.controller.sendLocalAutomationControl({
              workspaceId: resolved.realWorkspaceId,
              command: commandPayload,
            })
          : await this.controller.sendRemoteRpc<Record<string, unknown>>({
              targetDeviceId: resolved.hostDeviceId,
              method: 'cli/automation-control/send',
              params: {
                workspaceId: resolved.realWorkspaceId,
                ...(effectiveSessionId ? { sessionId: effectiveSessionId } : {}),
                command: commandPayload,
              },
            })) as Record<string, unknown>;

      // Match upstream `SessionControlIpc.automation`: verify wait belongs to `sessionId` before cancelling.
      if (cmdType === 'cancel' && effectiveSessionId) {
        const listRes = await dispatchAutomation({ type: 'list', sessionId: effectiveSessionId });
        if (listRes && typeof listRes === 'object' && listRes.ok === false) {
          throw new Error(
            typeof listRes.error === 'string' ? listRes.error : 'automation_control_failed'
          );
        }
        const waits = Array.isArray(listRes?.result)
          ? (listRes.result as Array<{ id?: unknown; sessionId?: unknown }>)
          : [];
        if (
          !waits.some(
            (wait) => wait.id === daemonCommand.id && wait.sessionId === effectiveSessionId
          )
        ) {
          throw new Error('automation_not_found');
        }
      }

      const rawRes = await dispatchAutomation(daemonCommand);
      if (rawRes && typeof rawRes === 'object' && rawRes.ok === false) {
        throw new Error(typeof rawRes.error === 'string' ? rawRes.error : 'automation_control_failed');
      }
      if (rawRes && typeof rawRes === 'object' && rawRes.ok === true && 'result' in rawRes) {
        if (cmdType === 'list') {
          return { type: 'list', waits: Array.isArray(rawRes.result) ? rawRes.result : [] };
        }
        if (cmdType === 'cancel') {
          return { type: 'cancel' };
        }
        if (cmdType === 'settings' || cmdType === 'configure') {
          return { type: 'settings', settings: rawRes.result };
        }
      }
      return rawRes;
    }

    // 4. Machine RPC (Code Collab, File Preview v3, Git, ACP config, etc.)
    if (channel === 'machineRpc.send') {
      const request = (args[0] ?? {}) as Record<string, unknown>;
      const method = String(request.method ?? '');
      if (isDisabledMachineRpcMethod(method)) {
        return { ok: false, error: 'disabled_in_web' };
      }
      const logicalWsId = String(request.workspaceId ?? '');
      const resolved = await this.resolveWorkspaceRoute(logicalWsId);
      const unwrapped = { ...request, workspaceId: resolved.realWorkspaceId };
      if (resolved.isLocal) {
        return await this.controller.sendLocalMachineRpc(unwrapped);
      }
      return await this.controller.sendRemoteRpc({
        targetDeviceId: resolved.hostDeviceId,
        method: 'cli/machine-rpc/send',
        params: { workspaceId: resolved.realWorkspaceId, request: unwrapped },
        timeoutMs: typeof request.timeoutMs === 'number' ? request.timeoutMs : 30_000,
      });
    }

    if (channel === 'machineRpc.isLocalFileMachine') {
      return false;
    }

    if (channel === 'machineRpc.previewFile' || channel === 'machineRpc.openHtmlPreview') {
      return null;
    }

    // 5. Local Projects (routed to target machine CLI; `selectDirectory` already blocked above)
    if (channel.startsWith('localProjects.')) {
      return await this.handleLocalProjectsInvoke(channel.slice('localProjects.'.length), args);
    }

    // 6. Native Workspace Meta: disabled in Web so LoroRepo uses browser IndexedDB cleanly
    if (channel === 'nativeWorkspaceMeta.available') {
      return false;
    }

    // 7. Benign UI shell IPCs
    if (channel === 'cli.getAutoStartEnabled') return { enabled: false };
    if (channel === 'cli.getDisabledLocalMachineId') return null;
    if (channel === 'cli.getOutputBacklog') return [];
    if (channel === 'app.getDefaultLinkHandler') return { isDefault: false };
    if (channel === 'app.setDefaultLinkHandler') return { requested: false, isDefault: false };
    if (channel === 'app.getAppIconState') {
      return { supported: false, current: 'default', available: [] };
    }
    if (channel === 'app.setAppIcon') return { ok: false };
    if (channel === 'app.getNativeEngineSwitch') {
      return {
        enabled: false,
        source: 'default',
        setting: null,
        settingAvailable: false,
        nextSource: 'default',
        restartRequired: false,
      };
    }
    if (channel === 'app.getAppServerCutoverSwitch' || channel === 'app.setAppServerCutoverEnabled') {
      return {
        enabled: false,
        source: 'default',
        setting: null,
        settingAvailable: false,
        nextSource: 'default',
        restartRequired: false,
        modules: {
          workspaceMeta: false,
          roostSessions: false,
          todayBridge: false,
          e2eeRuntime: false,
        },
      };
    }
    if (channel === 'app.getAppServerBridgeStatus') {
      return {
        cutoverEnabled: false,
        active: false,
        bridgeReady: false,
        hostControlActive: false,
        accountEpoch: 0,
        workspaceEpoch: 0,
        source: 'default',
        modules: {
          workspaceMeta: false,
          roostSessions: false,
          todayBridge: false,
          e2eeRuntime: false,
        },
        ownership: 'none',
        serverInstanceId: null,
        connectionEpoch: null,
        upgradeState: 'idle',
        upgradeMessage: null,
        activeAgentTurns: null,
        runningServerVersion: null,
        targetServerVersion: null,
      };
    }
    if (channel === 'app.reportNativeEngineRemote') return { ok: true };
    if (channel === 'app.getWindowWarmup') return { enabled: false };
    if (channel === 'app.getDevbarMetrics') return null;
    if (channel === 'app.isOnboardingCompleted') return true;
    if (channel === 'app.getTodayWindowAlwaysOnTop' || channel === 'app.setTodayWindowAlwaysOnTop') {
      return false;
    }
    if (channel === 'app.getFullscreen') return false;
    if (channel === 'app.getDevbarConfig') return { enabled: false };
    if (channel === 'app.getLinkInstallations' || channel === 'app.probePathLaunchers') return [];
    if (channel === 'app.collectNativeDiagnostics' || channel === 'app.consumePendingLocalClear') {
      return null;
    }
    if (channel === 'app.getAutoLaunchStatus') {
      return { enabled: false, openAsHidden: false, supported: false };
    }
    if (channel === 'app.getPreventSleepEnabled' || channel === 'app.getUsageSharingEnabled') {
      return false;
    }
    if (channel === 'app.isUsageSharingDisabledByEnv') return true;
    if (channel === 'app.getGlobalShortcuts') return {};
    if (channel === 'app.setNativeEngineEnabled') return { ok: false, enabled: false };
    if (channel === 'notifications.showSessionCompletion') {
      return { shown: false, reason: 'web_mode' };
    }
    if (
      channel === 'app.setNativeTheme' ||
      channel === 'app.setStartupThemeSource' ||
      channel === 'app.setLanguage' ||
      channel === 'app.notifyRendererMounted' ||
      channel === 'app.completeOnboarding' ||
      channel === 'app.setWindowBadge' ||
      channel === 'app.prepareCacheClear'
    ) {
      return { ok: true };
    }

    throw new Error(`Unsupported LodyNest Web IPC channel: ${channel}`);
  }

  private async dispatchLocalProjectControl(
    logicalWorkspaceId: string,
    controlReq: Record<string, unknown>,
    machineIdHint?: string
  ): Promise<Record<string, unknown>> {
    const resolved = await this.resolveWorkspaceRoute(logicalWorkspaceId, machineIdHint);
    const opType = String(controlReq.type ?? '');
    const unwrapped: Record<string, unknown> = { ...controlReq };
    if (LOCAL_PROJECT_NO_WORKSPACE_ID_TYPES.has(opType)) {
      delete unwrapped.workspaceId;
    } else if (resolved.realWorkspaceId) {
      unwrapped.workspaceId = resolved.realWorkspaceId;
    }
    if (resolved.isLocal) {
      return await this.controller.sendLocalProjectControl(unwrapped);
    }
    return await this.controller.sendRemoteRpc<Record<string, unknown>>({
      targetDeviceId: resolved.hostDeviceId,
      method: 'cli/local-project/control',
      params: { workspaceId: resolved.realWorkspaceId, request: unwrapped },
    });
  }

  private async handleLocalProjectsInvoke(op: string, args: unknown[]): Promise<unknown> {
    if (
      op === 'prepareLocalImage' ||
      op === 'prepareLocalAttachment' ||
      op === 'sendSessionFileLocal'
    ) {
      return { ok: false, error: 'unsupported_in_web' };
    }
    if (op === 'resolveLocalImage') {
      throw new Error('local_image_unavailable');
    }

    if (op === 'control') {
      const req = (args[0] ?? {}) as Record<string, unknown>;
      const logicalWsId = typeof req.workspaceId === 'string' ? req.workspaceId : '';
      const machineIdHint = typeof req.machineId === 'string' ? req.machineId : undefined;
      return await this.dispatchLocalProjectControl(logicalWsId, req, machineIdHint);
    }

    if (op === 'getGitState') {
      const workspaceId = String(args[0] ?? '');
      const localProjectId = String(args[1] ?? '');
      const res = await this.dispatchLocalProjectControl(workspaceId, {
        type: 'local-project/git-state',
        workspaceId,
        localProjectId,
      });
      if (!res.ok) return { error: String(res.message ?? res.error ?? 'Failed to get git state') };
      return res.type === 'local-project/git-state' && 'result' in res ? res.result : res;
    }

    if (op === 'listBranches') {
      const workspaceId = String(args[0] ?? '');
      const localProjectId = String(args[1] ?? '');
      const opts = (args[2] ?? {}) as { query?: string; limit?: number; cursor?: string };
      const res = await this.dispatchLocalProjectControl(workspaceId, {
        type: 'local-project/list-branches',
        workspaceId,
        localProjectId,
        ...(opts.query ? { query: opts.query } : {}),
        ...(opts.limit !== undefined ? { limit: opts.limit } : {}),
        ...(opts.cursor ? { cursor: opts.cursor } : {}),
      });
      if (!res.ok) return { error: String(res.message ?? res.error ?? 'Failed to list branches') };
      return res.type === 'local-project/list-branches' && 'result' in res ? res.result : res;
    }

    if (op === 'listFiles') {
      const workspaceId = String(args[0] ?? '');
      const localProjectId = String(args[1] ?? '');
      const opts = (args[2] ?? {}) as { maxFiles?: number };
      const res = await this.dispatchLocalProjectControl(workspaceId, {
        type: 'local-project/list-files',
        workspaceId,
        localProjectId,
        ...(opts.maxFiles !== undefined ? { maxFiles: opts.maxFiles } : {}),
      });
      if (!res.ok) {
        if (res.error === 'daemon_unavailable' || res.error === 'local_agent_disabled') {
          throw new Error('cli_not_running');
        }
        throw new Error(String(res.message ?? res.error ?? 'Failed to list project files'));
      }
      return res.type === 'local-project/list-files' && 'result' in res ? res.result : res;
    }

    if (op === 'listDir') {
      const workspaceId = String(args[0] ?? '');
      const localProjectId = String(args[1] ?? '');
      const relativePath = String(args[2] ?? '');
      const opts = (args[3] ?? {}) as { limit?: number };
      const res = await this.dispatchLocalProjectControl(workspaceId, {
        type: 'local-project/list-dir',
        workspaceId,
        localProjectId,
        relativePath,
        ...(opts.limit !== undefined ? { limit: opts.limit } : {}),
      });
      if (!res.ok) {
        if (res.error === 'daemon_unavailable' || res.error === 'local_agent_disabled') {
          throw new Error('cli_not_running');
        }
        throw new Error(String(res.message ?? res.error ?? 'Failed to list project directory'));
      }
      return res.type === 'local-project/list-dir' && 'result' in res ? res.result : res;
    }

    if (op === 'readFile') {
      const workspaceId = String(args[0] ?? '');
      const localProjectId = String(args[1] ?? '');
      const relativePath = String(args[2] ?? '');
      const opts = (args[3] ?? {}) as { maxBytes?: number };
      const res = await this.dispatchLocalProjectControl(workspaceId, {
        type: 'local-project/read-file',
        workspaceId,
        localProjectId,
        relativePath,
        ...(opts.maxBytes !== undefined ? { maxBytes: opts.maxBytes } : {}),
      });
      if (!res.ok) return null;
      return res.type === 'local-project/read-file' && 'result' in res ? res.result : res;
    }

    if (op === 'checkoutBranch') {
      const workspaceId = String(args[0] ?? '');
      const localProjectId = String(args[1] ?? '');
      const branchName = String(args[2] ?? '');
      const res = await this.dispatchLocalProjectControl(workspaceId, {
        type: 'local-project/checkout-branch',
        workspaceId,
        localProjectId,
        branchName,
      });
      if (!res.ok) {
        return { success: false, error: String(res.message ?? res.error ?? 'Failed to checkout branch') };
      }
      return res.type === 'local-project/checkout-branch' && 'result' in res ? res.result : res;
    }

    if (op === 'syncHistory') {
      const provider = args[0];
      const workspaceId = String(args[1] ?? '');
      const localProjectId = String(args[2] ?? '');
      const res = await this.dispatchLocalProjectControl(workspaceId, {
        type: 'local-project/sync-history',
        provider,
        workspaceId,
        localProjectId,
      });
      if (!res.ok) return { error: String(res.message ?? res.error ?? 'Failed to sync history') };
      return res.type === 'local-project/sync-history' && 'result' in res ? res.result : res;
    }

    if (op === 'importHistory') {
      const provider = args[0];
      const workspaceId = String(args[1] ?? '');
      const localProjectId = String(args[2] ?? '');
      const acpSessionIds = args[3];
      const res = await this.dispatchLocalProjectControl(workspaceId, {
        type: 'local-project/import-history',
        provider,
        workspaceId,
        localProjectId,
        acpSessionIds,
      });
      if (!res.ok) return { error: String(res.message ?? res.error ?? 'Failed to import history') };
      return res.type === 'local-project/import-history' && 'result' in res ? res.result : res;
    }

    if (op === 'resolveHistoryConflict') {
      const provider = args[0];
      const workspaceId = String(args[1] ?? '');
      const localProjectId = String(args[2] ?? '');
      const sessionId = args[3];
      const acpSessionId = args[4];
      const res = await this.dispatchLocalProjectControl(workspaceId, {
        type: 'local-project/resolve-history-conflict',
        provider,
        workspaceId,
        localProjectId,
        sessionId,
        acpSessionId,
      });
      if (!res.ok) {
        return { error: String(res.message ?? res.error ?? 'Failed to resolve history conflict') };
      }
      return res.type === 'local-project/resolve-history-conflict' && 'result' in res ? res.result : res;
    }

    if (op === 'listSessionWorktreeFiles') {
      const repoFullName = String(args[0] ?? '');
      const sessionId = String(args[1] ?? '');
      const opts = (args[2] ?? {}) as { maxFiles?: number };
      const res = await this.dispatchLocalProjectControl('', {
        type: 'worktree/list-files',
        repoFullName,
        sessionId,
        ...(opts.maxFiles !== undefined ? { maxFiles: opts.maxFiles } : {}),
      });
      if (!res.ok) {
        if (res.error === 'daemon_unavailable' || res.error === 'local_agent_disabled') {
          throw new Error('cli_not_running');
        }
        throw new Error(String(res.message ?? res.error ?? 'Failed to list worktree files'));
      }
      return res.type === 'worktree/list-files' && 'result' in res ? res.result : res;
    }

    if (op === 'readSessionWorktreeFile') {
      const repoFullName = String(args[0] ?? '');
      const sessionId = String(args[1] ?? '');
      const relativePath = String(args[2] ?? '');
      const opts = (args[3] ?? {}) as { maxBytes?: number };
      const res = await this.dispatchLocalProjectControl('', {
        type: 'worktree/read-file',
        repoFullName,
        sessionId,
        relativePath,
        ...(opts.maxBytes !== undefined ? { maxBytes: opts.maxBytes } : {}),
      });
      if (!res.ok) return null;
      return res.type === 'worktree/read-file' && 'result' in res ? res.result : res;
    }

    if (op === 'list') {
      const logicalWsId = String(args[0] ?? '');
      return await this.dispatchLocalProjectControl(logicalWsId, {
        type: 'local-project/list',
      });
    }

    const logicalWsId = String(args[0] ?? '');
    return await this.dispatchLocalProjectControl(logicalWsId, {
      type: op,
      workspaceId: logicalWsId,
      localProjectId: args[1],
      extra: args.slice(2),
    });
  }
}
