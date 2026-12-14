import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import {
  authorizeMeshRequest,
  grantCoversSession,
  listAuthorizedGrantsForAccount,
  sha256Hex,
  type DualClockSample,
  type HostLocalPolicy,
  type MeshGrant,
  type RequestedMeshAction,
  type VerifiedFreshnessAnchor,
  type VerifiedMeshState,
} from '../../mesh-core/src/index.ts';
import type { MeshSqliteStore } from './storage.ts';

export const MESH_DATA_PLANE_FRAME_TOPIC = 'cli/data-plane/frame';
const DATA_PLANE_MAX_LINE_BYTES = 32 * 1024 * 1024;
const DATA_PLANE_PING_MS = 15_000;
const DATA_PLANE_IDLE_TIMEOUT_MS = 45_000;

export interface LocalDataPlaneHandle {
  send(frame: Record<string, unknown>): void;
  close(): void;
  isConnected(): boolean;
}

export interface LocalWorkspaceDescriptor {
  workspaceId: string;
  name: string;
  slug: string;
  role?: string;
}

export interface LocalSessionSummary {
  workspaceId: string;
  sessionId: string;
  title: string;
  status: 'idle' | 'running' | 'error';
  updatedAt: number;
  attachmentIds?: string[];
}

export interface LocalSessionMessage {
  turnId: string;
  role: 'user' | 'assistant' | 'system';
  text: string;
  createdAt: number;
  requesterAccountId?: string;
  requireOwnerToolApproval?: boolean;
}

export interface LocalCliHostAdapter {
  /** Returns local machineId & active local workspaces without migrating or restarting CLI. */
  getHostInfo(): Promise<{
    machineId: string;
    cliOnline: boolean;
    workspaces: LocalWorkspaceDescriptor[];
    localUserId?: string;
    cliVersion?: string;
    pid?: number;
    homeDir?: string;
  }>;
  listSessions(workspaceId: string): Promise<LocalSessionSummary[]>;
  readSessionHistory(workspaceId: string, sessionId: string): Promise<LocalSessionMessage[]>;
  sendSessionChat(input: {
    workspaceId: string;
    sessionId: string;
    userTurnId: string;
    text: string;
    requesterAccountId: string;
    requireOwnerToolApproval?: boolean;
  }): Promise<{ accepted: true; userTurnId: string; sessionId: string }>;
  cancelSession(input: { workspaceId: string; sessionId: string }): Promise<{ cancelled: true }>;
  previewFile?(input: { workspaceId: string; sessionId: string; relativePath: string }): Promise<{
    content: string;
    mimeType: string;
  }>;
  /** Opens a persistent NDJSON Local Data Plane v7 bridge to the running local CLI daemon. */
  openDataPlane?(
    onFrame: (frame: Record<string, unknown>) => void,
    onStatus?: (connected: boolean) => void
  ): LocalDataPlaneHandle;
  /** Forwards a raw `/session-control` request (with optional NDJSON streaming responses). */
  sendRawSessionControl?(
    request: Record<string, unknown>,
    onResponse?: (chunk: Record<string, unknown>) => void
  ): Promise<Record<string, unknown>>;
  /** Forwards a raw `/automation-control` request. */
  sendRawAutomationControl?(request: Record<string, unknown>): Promise<Record<string, unknown>>;
  /** Forwards a raw `/machine-rpc` request. */
  sendRawMachineRpc?(request: Record<string, unknown>): Promise<Record<string, unknown>>;
  /** Forwards a raw `/local-project-control` request. */
  sendRawLocalProjectControl?(request: Record<string, unknown>): Promise<Record<string, unknown>>;
}

export interface UpstreamLocalRunFile {
  pid: number;
  socketPath: string;
  controlSocketPath: string;
  token?: string;
  version?: string;
  startedAt?: string;
  dataPlaneSocketPath?: string;
  /** Optional legacy alias supported for tests. */
  probeSocketPath?: string;
  /** Optional; upstream daemon.json omits machineId and exposes it via GET /healthz. */
  machineId?: string;
}

const LOCAL_IPC_TOKEN_HEADER = 'x-lody-local-token';
const LOCAL_CONTROL_HEADER = 'x-lody-local-control';
const LOCAL_IPC_MAX_RESPONSE_BODY_BYTES = 16 * 1024 * 1024; // 16 MiB

const SESSION_CONTROL_DEFAULT_TIMEOUT_MS = 30_000;
const SESSION_CONTROL_BINARY_INSTALL_TIMEOUT_MS = 300_000;
const SESSION_CONTROL_FILE_SEND_TIMEOUT_MS = 120_000;
const SESSION_CONTROL_RATE_LIMITS_TIMEOUT_MS = 60_000;
const SESSION_CONTROL_HISTORY_OPEN_TIMEOUT_MS = 60_000;
// Matches upstream `ACP_CAPABILITIES_REFRESH_CLIENT_BACKSTOP_MS` (queue wait + 3 npx attempts + margin).
const SESSION_CONTROL_CAPABILITIES_REFRESH_TIMEOUT_MS = 1_610_000;

/**
 * Matches upstream `apps/electron/src/main/services/local-session-control-budget.ts` so long-running
 * control operations (managed runtime download/update, provider model capability refresh, auth, file prep)
 * are never aborted prematurely at 30 seconds over Local/Mesh/Web bridges.
 */
export function resolveMeshSessionControlTimeoutMs(request: Record<string, unknown>): number {
  const msgType = typeof request.type === 'string' ? request.type : '';
  switch (msgType) {
    case 'machine/acp-capabilities-refresh':
      return SESSION_CONTROL_CAPABILITIES_REFRESH_TIMEOUT_MS;
    case 'machine/acp-authenticate':
    case 'machine/acp-binary-install':
      return SESSION_CONTROL_BINARY_INSTALL_TIMEOUT_MS;
    case 'session/image-prepare-local':
    case 'session/attachment-prepare':
    case 'session/file-send-local':
      return SESSION_CONTROL_FILE_SEND_TIMEOUT_MS;
    case 'machine/provider-rate-limits-refresh':
      return SESSION_CONTROL_RATE_LIMITS_TIMEOUT_MS;
    case 'session/history-subscription': {
      const sub =
        request.subscription && typeof request.subscription === 'object'
          ? (request.subscription as { action?: unknown })
          : null;
      return sub?.action === 'open'
        ? SESSION_CONTROL_HISTORY_OPEN_TIMEOUT_MS
        : SESSION_CONTROL_DEFAULT_TIMEOUT_MS;
    }
    default:
      return SESSION_CONTROL_DEFAULT_TIMEOUT_MS;
  }
}

function unixSocketHttpRequest(input: {
  socketPath: string;
  token?: string;
  method: 'GET' | 'POST';
  pathname: string;
  isControlEndpoint?: boolean;
  body?: unknown;
  timeoutMs?: number;
}): Promise<{ status: number; body: Record<string, unknown> }> {
  return new Promise((resolve, reject) => {
    const payload = input.body !== undefined ? JSON.stringify(input.body) : undefined;
    const req = http.request(
      {
        socketPath: input.socketPath,
        path: input.pathname,
        method: input.method,
        headers: {
          ...(input.token ? { [LOCAL_IPC_TOKEN_HEADER]: input.token } : {}),
          ...(input.isControlEndpoint ? { [LOCAL_CONTROL_HEADER]: '1' } : {}),
          ...(payload !== undefined
            ? {
                'Content-Type': 'application/json',
                'Content-Length': String(Buffer.byteLength(payload)),
              }
            : {}),
        },
        timeout: input.timeoutMs ?? 10_000,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        res.on('data', (c: Buffer) => {
          totalBytes += c.length;
          if (totalBytes > LOCAL_IPC_MAX_RESPONSE_BODY_BYTES) {
            req.destroy(new Error(`Local IPC response exceeds ${LOCAL_IPC_MAX_RESPONSE_BODY_BYTES} bytes`));
            return;
          }
          chunks.push(c);
        });
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed: Record<string, unknown> = {};
          try {
            parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
          } catch {
            parsed = { raw: text };
          }
          resolve({ status: res.statusCode ?? 0, body: parsed });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error(`Local IPC timeout on ${input.pathname}`)));
    req.on('error', reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

function unixSocketStreamingHttpRequest(input: {
  socketPath: string;
  token?: string;
  pathname: string;
  isControlEndpoint?: boolean;
  body: unknown;
  onChunk?: (chunk: Record<string, unknown>) => void;
  timeoutMs?: number;
}): Promise<{ status: number; body: Record<string, unknown> }> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(input.body);
    const req = http.request(
      {
        socketPath: input.socketPath,
        path: input.pathname,
        method: 'POST',
        headers: {
          ...(input.token ? { [LOCAL_IPC_TOKEN_HEADER]: input.token } : {}),
          ...(input.isControlEndpoint ? { [LOCAL_CONTROL_HEADER]: '1' } : {}),
          Accept: 'application/x-ndjson, application/json',
          'Content-Type': 'application/json',
          'Content-Length': String(Buffer.byteLength(payload)),
        },
        timeout: input.timeoutMs ?? 30_000,
      },
      (res) => {
        const statusCode = res.statusCode ?? 0;
        const contentType = String(res.headers['content-type'] ?? '').toLowerCase();
        const isNdjson = contentType.includes('application/x-ndjson');
        const decoder = new StringDecoder('utf8');
        let lineBuffer = '';
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        const responses: Record<string, unknown>[] = [];
        let sawEnvelope = false;
        let sawComplete = false;
        let streamError: { error: string; status?: number; details?: unknown } | null = null;

        const handleNdjsonLine = (rawLine: string) => {
          const line = rawLine.trim();
          if (!line) return;
          let parsed: Record<string, unknown>;
          try {
            parsed = JSON.parse(line) as Record<string, unknown>;
          } catch {
            if (!streamError) {
              streamError = { error: 'invalid_ndjson_frame' };
            }
            return;
          }
          if (parsed.kind === 'response' && parsed.response && typeof parsed.response === 'object') {
            sawEnvelope = true;
            const inner = parsed.response as Record<string, unknown>;
            responses.push(inner);
            input.onChunk?.(inner);
            return;
          }
          if (parsed.kind === 'complete') {
            sawEnvelope = true;
            sawComplete = true;
            return;
          }
          if (parsed.kind === 'error') {
            sawEnvelope = true;
            streamError = {
              error: typeof parsed.error === 'string' ? parsed.error : 'session_control_error',
              ...(typeof parsed.status === 'number' ? { status: parsed.status } : {}),
              ...(parsed.details !== undefined ? { details: parsed.details } : {}),
            };
            return;
          }
          // Backward compatibility for mocks/legacy servers streaming bare response frames
          responses.push(parsed);
          input.onChunk?.(parsed);
        };

        res.on('data', (c: Buffer) => {
          totalBytes += c.length;
          if (totalBytes > LOCAL_IPC_MAX_RESPONSE_BODY_BYTES) {
            req.destroy(new Error(`Local IPC response exceeds ${LOCAL_IPC_MAX_RESPONSE_BODY_BYTES} bytes`));
            return;
          }
          if (isNdjson) {
            lineBuffer += decoder.write(c);
            let nl: number;
            while ((nl = lineBuffer.indexOf('\n')) !== -1) {
              const line = lineBuffer.slice(0, nl);
              lineBuffer = lineBuffer.slice(nl + 1);
              handleNdjsonLine(line);
            }
          } else {
            chunks.push(c);
          }
        });
        res.on('end', () => {
          if (isNdjson) {
            lineBuffer += decoder.end();
            handleNdjsonLine(lineBuffer);
            if (streamError) {
              resolve({
                status: streamError.status ?? (statusCode === 200 ? 500 : statusCode),
                body: {
                  ok: false,
                  error: streamError.error,
                  ...(streamError.details !== undefined ? { details: streamError.details } : {}),
                },
              });
              return;
            }
            if (sawEnvelope && !sawComplete) {
              resolve({
                status: 502,
                body: { ok: false, error: 'stream_incomplete' },
              });
              return;
            }
            if (statusCode === 200) {
              resolve({
                status: 200,
                body: { ok: true, responses },
              });
              return;
            }
            resolve({
              status: statusCode,
              body: sawEnvelope
                ? { ok: false, error: `HTTP ${statusCode}` }
                : (responses[responses.length - 1] ?? { ok: false, error: `HTTP ${statusCode}` }),
            });
            return;
          }
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed: Record<string, unknown> = {};
          try {
            parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
          } catch {
            parsed = { raw: text };
          }
          if (statusCode === 200 && parsed.ok === true && Array.isArray(parsed.responses)) {
            for (const item of parsed.responses) {
              if (item && typeof item === 'object') {
                input.onChunk?.(item as Record<string, unknown>);
              }
            }
          }
          resolve({ status: statusCode, body: parsed });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error(`Local IPC timeout on ${input.pathname}`)));
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

function resolveDataPlaneSocketPathFromRunFile(rf: UpstreamLocalRunFile): string {
  if (rf.dataPlaneSocketPath) return rf.dataPlaneSocketPath;
  if (rf.socketPath.includes('-probe')) {
    return rf.socketPath.replace('-probe', '-loro-data-plane');
  }
  return path.join(path.dirname(rf.socketPath), 'lody-oss-loro-data-plane.sock');
}

function validateSafeRelativePreviewPath(relativePath: string): string {
  const trimmed = relativePath.trim();
  if (!trimmed || trimmed.includes('\0') || trimmed.includes('\\')) {
    throw new Error('Invalid relative file path');
  }
  if (trimmed.startsWith('/') || /^[a-zA-Z]:/.test(trimmed)) {
    throw new Error('Absolute file paths are forbidden');
  }
  const segments = trimmed.split('/');
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..') {
      throw new Error('Path traversal segments are forbidden');
    }
  }
  return segments.join('/');
}

/**
 * Production adapter bridging directly to the running upstream Lody Local Mode
 * CLI daemon via its private `0600` `run/daemon.json` run-file & Unix sockets
 * (`socketPath` probe + `controlSocketPath` control).
 * Matches `packages/shared/src/node/local-ipc.ts` verbatim with zero upstream edits.
 */
export class UpstreamLocalCliIpcAdapter implements LocalCliHostAdapter {
  private readonly localDataDir: string;
  private readonly runFilePath: string;
  private cachedRunFile: UpstreamLocalRunFile | null = null;
  private cachedMachineId: string | null = null;

  constructor(options: { localDataDir: string; runFilePath?: string }) {
    this.localDataDir = options.localDataDir;
    this.runFilePath =
      options.runFilePath ?? path.join(options.localDataDir, 'run', 'daemon.json');
  }

  private readSafeRegularFile(filePath: string): string | null {
    try {
      const stat = fs.lstatSync(filePath);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > LOCAL_IPC_MAX_RESPONSE_BODY_BYTES) {
        return null;
      }
      if (process.platform !== 'win32' && typeof process.getuid === 'function') {
        const uid = process.getuid();
        if (stat.uid !== uid) return null;
        const dirStat = fs.lstatSync(path.dirname(filePath));
        if (!dirStat.isDirectory() || dirStat.isSymbolicLink() || dirStat.uid !== uid) {
          return null;
        }
      }
      return fs.readFileSync(filePath, 'utf8');
    } catch {
      return null;
    }
  }

  private readLocalMachineIdFallback(): string | null {
    const raw = this.readSafeRegularFile(path.join(this.localDataDir, 'machine-id'));
    const trimmed = raw?.trim() ?? '';
    return trimmed || null;
  }

  private readLocalWorkspaceCatalog(): {
    localUserId?: string;
    machineId?: string;
    workspaces: LocalWorkspaceDescriptor[];
  } | null {
    const raw = this.readSafeRegularFile(path.join(this.localDataDir, 'workspace-catalog.json'));
    if (!raw) return null;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      return null;
    }
    const identity =
      parsed.identity && typeof parsed.identity === 'object'
        ? (parsed.identity as Record<string, unknown>)
        : null;
    const machine =
      parsed.machine && typeof parsed.machine === 'object'
        ? (parsed.machine as Record<string, unknown>)
        : null;
    const localUserId =
      typeof identity?.userId === 'string' && identity.userId.trim().startsWith('local:')
        ? identity.userId.trim()
        : undefined;
    const machineId =
      typeof machine?.machineId === 'string' && machine.machineId.trim()
        ? machine.machineId.trim()
        : undefined;
    const rawList = Array.isArray(parsed.workspaces)
      ? (parsed.workspaces as Array<Record<string, unknown>>)
      : [];
    const workspaces: LocalWorkspaceDescriptor[] = rawList
      .filter((w) => w && typeof w === 'object' && w.state !== 'remote_missing')
      .map((w) => {
        const workspaceId = String(w.workspaceId ?? w.id ?? '').trim();
        const name = typeof w.name === 'string' && w.name.trim() ? w.name.trim() : 'Local';
        const slug = typeof w.slug === 'string' && w.slug.trim() ? w.slug.trim() : 'local';
        const role = typeof w.role === 'string' && w.role.trim() ? w.role.trim() : 'owner';
        return { workspaceId, name, slug, role };
      })
      .filter((w) => Boolean(w.workspaceId));
    return {
      ...(localUserId ? { localUserId } : {}),
      ...(machineId ? { machineId } : {}),
      workspaces,
    };
  }

  private loadRunFile(): UpstreamLocalRunFile {
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(this.runFilePath);
    } catch {
      throw new Error(`Local Lody CLI daemon run-file not found at ${this.runFilePath}`);
    }
    if (!stat.isFile() || stat.isSymbolicLink()) {
      throw new Error(`Refusing non-regular or symlink local IPC run-file: ${this.runFilePath}`);
    }
    if (process.platform !== 'win32' && typeof process.getuid === 'function') {
      const uid = process.getuid();
      if (stat.uid !== uid) {
        throw new Error(`Local IPC run-file not owned by current user (uid=${stat.uid})`);
      }
      const dirStat = fs.lstatSync(path.dirname(this.runFilePath));
      if (!dirStat.isDirectory() || dirStat.isSymbolicLink() || dirStat.uid !== uid) {
        throw new Error('Local IPC run directory ownership check failed');
      }
    }
    const raw = JSON.parse(fs.readFileSync(this.runFilePath, 'utf8')) as Partial<UpstreamLocalRunFile>;
    const socketPath = raw.socketPath || raw.probeSocketPath;
    if (!socketPath || !raw.controlSocketPath) {
      throw new Error('Malformed local Lody CLI daemon run-file');
    }
    const normalized: UpstreamLocalRunFile = {
      pid: typeof raw.pid === 'number' ? raw.pid : 0,
      socketPath,
      controlSocketPath: raw.controlSocketPath,
      ...(raw.token ? { token: raw.token } : {}),
      ...(raw.version ? { version: raw.version } : {}),
      ...(raw.startedAt ? { startedAt: raw.startedAt } : {}),
      ...(raw.dataPlaneSocketPath ? { dataPlaneSocketPath: raw.dataPlaneSocketPath } : {}),
      ...(raw.machineId ? { machineId: raw.machineId } : {}),
    };
    this.cachedRunFile = normalized;
    if (normalized.machineId) this.cachedMachineId = normalized.machineId;
    return normalized;
  }

  private async resolveMachineId(rf: UpstreamLocalRunFile): Promise<string> {
    if (rf.machineId) {
      this.cachedMachineId = rf.machineId;
      return rf.machineId;
    }
    if (this.cachedMachineId) return this.cachedMachineId;
    const health = await unixSocketHttpRequest({
      socketPath: rf.socketPath,
      token: rf.token,
      method: 'GET',
      pathname: '/healthz',
      timeoutMs: 3_000,
    });
    if (health.status === 200 && typeof health.body.machineId === 'string' && health.body.machineId) {
      this.cachedMachineId = health.body.machineId;
      return health.body.machineId;
    }
    throw new Error('Could not resolve machineId from local CLI /healthz');
  }

  async getHostInfo(): Promise<{
    machineId: string;
    cliOnline: boolean;
    workspaces: LocalWorkspaceDescriptor[];
    localUserId?: string;
    cliVersion?: string;
    pid?: number;
    homeDir?: string;
  }> {
    const catalog = this.readLocalWorkspaceCatalog();
    try {
      const rf = this.loadRunFile();
      const health = await unixSocketHttpRequest({
        socketPath: rf.socketPath,
        token: rf.token,
        method: 'GET',
        pathname: '/healthz',
        timeoutMs: 3_000,
      });
      const machineId =
        (typeof health.body.machineId === 'string' && health.body.machineId.trim()) ||
        rf.machineId ||
        this.cachedMachineId ||
        catalog?.machineId ||
        this.readLocalMachineIdFallback() ||
        'local-offline';
      const cliVersion =
        (typeof health.body.cliVersion === 'string' && health.body.cliVersion.trim()) ||
        rf.version ||
        undefined;
      const pid =
        typeof health.body.pid === 'number' && health.body.pid > 0
          ? health.body.pid
          : rf.pid > 0
            ? rf.pid
            : undefined;
      const homeDir =
        typeof health.body.homeDir === 'string' && health.body.homeDir.trim()
          ? health.body.homeDir.trim()
          : undefined;
      if (health.status !== 200) {
        return {
          machineId,
          cliOnline: false,
          workspaces: catalog?.workspaces ?? [],
          ...(catalog?.localUserId ? { localUserId: catalog.localUserId } : {}),
        };
      }
      this.cachedMachineId = machineId;
      let rawWorkspaces: Array<{
        id?: string;
        workspaceId?: string;
        name?: string;
        slug?: string | null;
        role?: string;
      }> = [];
      try {
        const stateRes = await unixSocketHttpRequest({
          socketPath: rf.socketPath,
          token: rf.token,
          method: 'GET',
          pathname: '/state',
          timeoutMs: 3_000,
        });
        if (stateRes.status === 200) {
          // Real upstream Lody CLI `CliRuntimeState` exposes `connectedWorkspaces`
          // (packages/shared/src/electron-ipc.ts); keep `workspaces` fallback for older/mock probes.
          if (Array.isArray(stateRes.body.connectedWorkspaces)) {
            rawWorkspaces = stateRes.body.connectedWorkspaces as typeof rawWorkspaces;
          } else if (Array.isArray(stateRes.body.workspaces)) {
            rawWorkspaces = stateRes.body.workspaces as typeof rawWorkspaces;
          }
        }
      } catch {
        // Fall through to workspace-catalog.json fallback below
      }
      const catalogById = new Map((catalog?.workspaces ?? []).map((w) => [w.workspaceId, w]));
      const fromState: LocalWorkspaceDescriptor[] = rawWorkspaces
        .map((w) => {
          const workspaceId = String(w.workspaceId ?? w.id ?? '').trim();
          const cat = catalogById.get(workspaceId);
          const name =
            (typeof w.name === 'string' && w.name.trim()) || cat?.name || 'Local';
          const slug =
            (typeof w.slug === 'string' && w.slug.trim()) || cat?.slug || 'local';
          const role =
            (typeof w.role === 'string' && w.role.trim()) || cat?.role || 'owner';
          return { workspaceId, name, slug, role };
        })
        .filter((w) => Boolean(w.workspaceId));
      const workspaces = fromState.length > 0 ? fromState : (catalog?.workspaces ?? []);
      return {
        machineId,
        cliOnline: true,
        workspaces,
        ...(catalog?.localUserId ? { localUserId: catalog.localUserId } : {}),
        ...(cliVersion ? { cliVersion } : {}),
        ...(pid !== undefined ? { pid } : {}),
        ...(homeDir ? { homeDir } : {}),
      };
    } catch {
      return {
        machineId:
          this.cachedMachineId ??
          this.cachedRunFile?.machineId ??
          catalog?.machineId ??
          this.readLocalMachineIdFallback() ??
          'local-offline',
        cliOnline: false,
        workspaces: catalog?.workspaces ?? [],
        ...(catalog?.localUserId ? { localUserId: catalog.localUserId } : {}),
      };
    }
  }

  async listSessions(workspaceId: string): Promise<LocalSessionSummary[]> {
    const rf = this.loadRunFile();
    const machineId = await this.resolveMachineId(rf);
    const res = await unixSocketHttpRequest({
      socketPath: rf.controlSocketPath,
      token: rf.token,
      method: 'POST',
      pathname: '/machine-rpc',
      isControlEndpoint: true,
      body: {
        machineId,
        workspaceId,
        method: 'session/live-status',
        params: {},
      },
    });
    if (res.status !== 200 || !Array.isArray(res.body.sessions)) return [];
    return (res.body.sessions as Array<Record<string, unknown>>).map((s) => ({
      workspaceId,
      sessionId: String(s.sessionId ?? s.id ?? ''),
      title: String(s.title ?? 'Session'),
      status: (s.status === 'running' ? 'running' : 'idle') as 'idle' | 'running',
      updatedAt: typeof s.updatedAt === 'number' ? s.updatedAt : Date.now(),
    }));
  }

  async readSessionHistory(workspaceId: string, sessionId: string): Promise<LocalSessionMessage[]> {
    const rf = this.loadRunFile();
    const machineId = await this.resolveMachineId(rf);
    const res = await unixSocketHttpRequest({
      socketPath: rf.controlSocketPath,
      token: rf.token,
      method: 'POST',
      pathname: '/machine-rpc',
      isControlEndpoint: true,
      body: {
        machineId,
        workspaceId,
        method: 'session/history-read',
        params: { sessionId, limit: 200 },
      },
    });
    if (res.status !== 200) {
      throw new Error(`session/history-read failed (HTTP ${res.status})`);
    }
    const items = Array.isArray(res.body.items)
      ? (res.body.items as Array<Record<string, unknown>>)
      : [];
    return items.map((item, idx) => ({
      turnId: String(item.id ?? item.turnId ?? `turn_${idx}`),
      role: (item.role === 'assistant' || item.role === 'system' ? item.role : 'user') as
        | 'user'
        | 'assistant'
        | 'system',
      text: String(item.text ?? item.content ?? ''),
      createdAt: typeof item.createdAt === 'number' ? item.createdAt : Date.now(),
    }));
  }

  async sendSessionChat(input: {
    workspaceId: string;
    sessionId: string;
    userTurnId: string;
    text: string;
    requesterAccountId: string;
    requireOwnerToolApproval?: boolean;
  }): Promise<{ accepted: true; userTurnId: string; sessionId: string }> {
    const rf = this.loadRunFile();
    const machineId = await this.resolveMachineId(rf);
    const res = await unixSocketHttpRequest({
      socketPath: rf.controlSocketPath,
      token: rf.token,
      method: 'POST',
      pathname: '/session-control',
      isControlEndpoint: true,
      body: {
        type: 'session/chat',
        machineId,
        workspaceId: input.workspaceId,
        sessionId: input.sessionId,
        userTurnId: input.userTurnId,
        message: input.text,
        ...(input.requireOwnerToolApproval ? { requireOwnerToolApproval: true } : {}),
      },
    });
    if (res.status !== 200 || res.body.ok === false) {
      throw new Error(`Local CLI rejected session/chat: ${JSON.stringify(res.body)}`);
    }
    return { accepted: true, userTurnId: input.userTurnId, sessionId: input.sessionId };
  }

  async cancelSession(input: { workspaceId: string; sessionId: string }): Promise<{ cancelled: true }> {
    const rf = this.loadRunFile();
    const machineId = await this.resolveMachineId(rf);
    const res = await unixSocketHttpRequest({
      socketPath: rf.controlSocketPath,
      token: rf.token,
      method: 'POST',
      pathname: '/session-control',
      isControlEndpoint: true,
      body: {
        type: 'session/cancel',
        machineId,
        workspaceId: input.workspaceId,
        sessionId: input.sessionId,
      },
    });
    if (res.status !== 200 || res.body.ok === false) {
      throw new Error(`Local CLI rejected session/cancel: ${JSON.stringify(res.body)}`);
    }
    return { cancelled: true };
  }

  openDataPlane(
    onFrame: (frame: Record<string, unknown>) => void,
    onStatus?: (connected: boolean) => void
  ): LocalDataPlaneHandle {
    let closed = false;
    let connected = false;
    let socket: net.Socket | null = null;
    let redialTimer: ReturnType<typeof setTimeout> | null = null;
    let pingTimer: ReturnType<typeof setInterval> | null = null;
    let lastInboundAt = 0;
    const pendingOutbound: string[] = [];

    const setConnected = (next: boolean) => {
      if (connected === next) return;
      connected = next;
      try {
        onStatus?.(next);
      } catch {
        // Ignore listener errors
      }
    };

    const clearTimers = () => {
      if (redialTimer) {
        clearTimeout(redialTimer);
        redialTimer = null;
      }
      if (pingTimer) {
        clearInterval(pingTimer);
        pingTimer = null;
      }
    };

    const scheduleRedial = () => {
      if (closed || redialTimer) return;
      redialTimer = setTimeout(() => {
        redialTimer = null;
        dial();
      }, 1_500);
      redialTimer.unref();
    };

    const dial = () => {
      if (closed) return;
      let rf: UpstreamLocalRunFile;
      try {
        rf = this.loadRunFile();
      } catch {
        scheduleRedial();
        return;
      }
      const sockPath = resolveDataPlaneSocketPathFromRunFile(rf);
      const sock = net.createConnection(sockPath);
      socket = sock;
      let authenticated = false;
      const decoder = new StringDecoder('utf8');
      let buffer = '';

      sock.on('connect', () => {
        if (closed) {
          sock.destroy();
          return;
        }
        lastInboundAt = Date.now();
        sock.write(`${JSON.stringify({ type: 'authenticate', token: rf.token ?? '' })}\n`);
      });

      sock.on('data', (chunk: Buffer) => {
        lastInboundAt = Date.now();
        buffer += decoder.write(chunk);
        if (Buffer.byteLength(buffer, 'utf8') > DATA_PLANE_MAX_LINE_BYTES) {
          sock.destroy(new Error('Local Data Plane line exceeds frame limit'));
          return;
        }
        let nl: number;
        while ((nl = buffer.indexOf('\n')) !== -1) {
          const line = buffer.slice(0, nl).trim();
          buffer = buffer.slice(nl + 1);
          if (!line) continue;
          let msg: Record<string, unknown>;
          try {
            msg = JSON.parse(line) as Record<string, unknown>;
          } catch {
            continue;
          }
          if (!authenticated) {
            if (msg.type === 'authenticated') {
              authenticated = true;
              setConnected(true);
              while (pendingOutbound.length > 0 && !sock.destroyed) {
                const nextLine = pendingOutbound.shift()!;
                sock.write(nextLine);
              }
              if (pingTimer) clearInterval(pingTimer);
              pingTimer = setInterval(() => {
                if (closed || sock.destroyed) return;
                if (Date.now() - lastInboundAt > DATA_PLANE_IDLE_TIMEOUT_MS) {
                  sock.destroy(new Error('Local Data Plane idle timeout'));
                  return;
                }
                sock.write(`${JSON.stringify({ protocolVersion: 7, type: 'ping' })}\n`);
              }, DATA_PLANE_PING_MS);
              pingTimer.unref();
            } else {
              sock.destroy();
            }
            continue;
          }
          if (msg.type === 'pong') continue;
          try {
            onFrame(msg);
          } catch {
            // Isolate callback failures
          }
        }
      });

      const onDrop = () => {
        if (socket === sock) socket = null;
        if (pingTimer) {
          clearInterval(pingTimer);
          pingTimer = null;
        }
        setConnected(false);
        scheduleRedial();
      };
      sock.on('error', () => {
        // Handled by close
      });
      sock.once('close', onDrop);
    };

    dial();

    return {
      send(frame: Record<string, unknown>) {
        if (closed) return;
        const line = `${JSON.stringify(frame)}\n`;
        if (connected && socket && !socket.destroyed) {
          socket.write(line);
        } else if (pendingOutbound.length < 256) {
          pendingOutbound.push(line);
        }
      },
      close() {
        closed = true;
        clearTimers();
        pendingOutbound.length = 0;
        if (socket) {
          const s = socket;
          socket = null;
          s.destroy();
        }
        setConnected(false);
      },
      isConnected() {
        return connected;
      },
    };
  }

  async sendRawSessionControl(
    request: Record<string, unknown>,
    onResponse?: (chunk: Record<string, unknown>) => void
  ): Promise<Record<string, unknown>> {
    const rf = this.loadRunFile();
    const machineId = await this.resolveMachineId(rf);
    const body = { ...request, machineId };
    const res = await unixSocketStreamingHttpRequest({
      socketPath: rf.controlSocketPath,
      token: rf.token,
      pathname: '/session-control',
      isControlEndpoint: true,
      body,
      onChunk: onResponse,
      timeoutMs: resolveMeshSessionControlTimeoutMs(request),
    });
    if (res.status !== 200 || res.body.ok === false) {
      return {
        ok: false,
        error:
          typeof res.body.error === 'string' && res.body.error
            ? res.body.error
            : `Local CLI /session-control failed (HTTP ${res.status})`,
        details: res.body,
      };
    }
    return Array.isArray(res.body.responses) ? res.body : { ok: true, responses: [] };
  }

  async sendRawAutomationControl(request: Record<string, unknown>): Promise<Record<string, unknown>> {
    const rf = this.loadRunFile();
    const machineId = await this.resolveMachineId(rf);
    const res = await unixSocketHttpRequest({
      socketPath: rf.controlSocketPath,
      token: rf.token,
      method: 'POST',
      pathname: '/automation-control',
      isControlEndpoint: true,
      body: { ...request, machineId },
      timeoutMs: 30_000,
    });
    if (res.status !== 200) {
      return {
        ok: false,
        error:
          typeof res.body.error === 'string' && res.body.error
            ? res.body.error
            : `Local CLI /automation-control failed (HTTP ${res.status})`,
      };
    }
    return res.body;
  }

  async sendRawMachineRpc(request: Record<string, unknown>): Promise<Record<string, unknown>> {
    const rf = this.loadRunFile();
    const machineId = await this.resolveMachineId(rf);
    const timeoutMs =
      typeof request.timeoutMs === 'number' && Number.isFinite(request.timeoutMs) && request.timeoutMs > 0
        ? request.timeoutMs
        : 30_000;
    const res = await unixSocketHttpRequest({
      socketPath: rf.controlSocketPath,
      token: rf.token,
      method: 'POST',
      pathname: '/machine-rpc',
      isControlEndpoint: true,
      body: { ...request, machineId },
      timeoutMs,
    });
    if (res.status !== 200) {
      return {
        ok: false,
        error:
          typeof res.body.error === 'string' && res.body.error
            ? res.body.error
            : `Local CLI /machine-rpc failed (HTTP ${res.status})`,
        details: res.body,
      };
    }
    return res.body;
  }

  async sendRawLocalProjectControl(request: Record<string, unknown>): Promise<Record<string, unknown>> {
    const rf = this.loadRunFile();
    const machineId = await this.resolveMachineId(rf);
    const res = await unixSocketHttpRequest({
      socketPath: rf.controlSocketPath,
      token: rf.token,
      method: 'POST',
      pathname: '/local-project-control',
      isControlEndpoint: true,
      body: { ...request, machineId },
      timeoutMs: 30_000,
    });
    if (res.status !== 200) {
      return {
        ok: false,
        ...(typeof request.type === 'string' ? { type: request.type } : {}),
        error:
          typeof res.body.error === 'string' && res.body.error
            ? res.body.error
            : `Local CLI /local-project-control failed (HTTP ${res.status})`,
        ...(typeof res.body.message === 'string' ? { message: res.body.message } : {}),
      };
    }
    return res.body;
  }
}

export interface HostBridgeDeps {
  store: MeshSqliteStore;
  localHostAdapter: LocalCliHostAdapter;
  getHostDeviceId: () => string;
  getVerifiedState: () => VerifiedMeshState;
  getFreshnessAnchor: () => VerifiedFreshnessAnchor | null;
  getBootId: () => string;
  getClock: () => DualClockSample;
  getHostPolicy: () => HostLocalPolicy;
  isHostActiveCenter: () => boolean;
  /** Emits an event frame back to a connected remote peer over MeshFrameLink. */
  emitPeerTopic?: (remoteDeviceId: string, topic: string, payload: unknown) => boolean;
}

const DISABLED_REMOTE_RPC_PREFIXES = ['terminal/', 'terminal.', 'publicBrowser.', 'session/preview-'];

function isDisabledRemoteFeatureMethod(method: string): boolean {
  const lower = method.toLowerCase();
  return DISABLED_REMOTE_RPC_PREFIXES.some((prefix) => lower.startsWith(prefix.toLowerCase()));
}

const WRITE_MACHINE_RPC_METHODS = new Set([
  'code-collab/save-text',
  'session/history-write',
  'session/dispatch-turn',
  'session/chat',
  'session/cancel',
  'session/terminate',
  'session/fork',
  'session/edit-and-resend',
  'session/steer',
  'session/goal',
  'session/generate-title',
  'machine/restart',
  'machine/upgrade',
  'machine/acp-authenticate',
  'machine/acp-binary-install',
  'sorbet/host-settings-update',
]);

const READ_ONLY_AGENT_CONFIG_ACTIONS = new Set(['list', 'approvals']);
const READ_ONLY_GIT_HOST_ACTIONS = new Set([
  'list',
  'discover',
  'test',
  'list-repos',
  'list-branches',
  'mr-get-details',
  'mr-get-changes',
  'mr-get-file-content',
]);
const READ_ONLY_MEMORY_ACTIONS = new Set(['list']);
const READ_ONLY_SORBET_METHODS = new Set([
  'sorbet/credentials-list',
  'sorbet/providers-list',
  'sorbet/host-settings-get',
]);

export function classifySameAccountMachineRpcAction(
  rpcMethod: string,
  rpcRequest: Record<string, unknown>
): RequestedMeshAction {
  if (WRITE_MACHINE_RPC_METHODS.has(rpcMethod)) return 'execute';
  const params =
    rpcRequest.params && typeof rpcRequest.params === 'object'
      ? (rpcRequest.params as Record<string, unknown>)
      : null;
  const action = typeof params?.action === 'string' ? params.action : '';
  if (rpcMethod === 'machine/agent-config') {
    return READ_ONLY_AGENT_CONFIG_ACTIONS.has(action) ? 'read' : 'execute';
  }
  if (rpcMethod === 'machine/git-host-control') {
    return READ_ONLY_GIT_HOST_ACTIONS.has(action) ? 'read' : 'execute';
  }
  if (rpcMethod === 'machine/memory') {
    return READ_ONLY_MEMORY_ACTIONS.has(action) ? 'read' : 'execute';
  }
  if (rpcMethod.startsWith('sorbet/') && !READ_ONLY_SORBET_METHODS.has(rpcMethod)) {
    return 'execute';
  }
  return 'read';
}

const SAME_ACCOUNT_READ_SESSION_CONTROL_TYPES = new Set([
  'session/status',
  'session/live-status',
  'session/history-read',
  'session/preview-status',
  'machine/status',
  'machine/ping',
  'machine/dsh-providers',
  'machine/acp-binary-status',
]);
const CROSS_ACCOUNT_READ_SESSION_CONTROL_TYPES = new Set(['session/status']);
const CROSS_ACCOUNT_EXECUTE_SESSION_CONTROL_TYPES = new Set([
  'session/chat',
  'session/cancel',
  'session/respond-permission',
  'session/answer-question',
  'session/steer',
  'session/set-model',
  'session/set-mode',
]);
const CROSS_ACCOUNT_READ_MACHINE_RPC_METHODS = new Set(['session/history-read', 'session/status']);
const CROSS_ACCOUNT_HOST_FILES_READ_MACHINE_RPC_METHODS = new Set([
  'file/preview',
  'file/download',
  'file/download-chunk',
  'file/list-dir',
  'code-collab/diff',
  'code-collab/get-diff',
  'code-collab/list-files',
  'code-collab/read-file',
  'code-collab/status',
  'project/probe-local-member',
]);
const READ_ONLY_LOCAL_PROJECT_OPS = new Set([
  'getGitState',
  'listBranches',
  'listDir',
  'listFiles',
  'readFile',
  'stat',
  'list',
  'local-project/list',
  'local-project/list-roots',
  'local-project/browse-dir',
  'local-project/removal-preflight',
  'local-project/git-state',
  'local-project/list-branches',
  'local-project/list-files',
  'local-project/search-files',
  'local-project/list-dir',
  'local-project/list-skills',
  'local-project/list-global-skills',
  'local-project/read-file',
  'local-project/get-worktree-setup',
  'local-project/get-worktree-cleanup',
  'worktree/list-files',
  'worktree/read-file',
]);

/** Upstream `.strict()` LocalProjectControlRequest variants that forbid a top-level `workspaceId` field. */
const LOCAL_PROJECT_NO_WORKSPACE_ID_TYPES = new Set([
  'local-project/list',
  'local-project/list-roots',
  'local-project/add',
  'worktree/list-files',
  'worktree/read-file',
]);

function extractSessionIdFromDataPlaneRoom(room: unknown): string | null {
  if (!room || typeof room !== 'object') return null;
  const rec = room as { scope?: unknown; docId?: unknown; flockDocId?: unknown };
  if (rec.scope === 'doc' && typeof rec.docId === 'string') {
    if (rec.docId.startsWith('session:')) return rec.docId.slice('session:'.length) || null;
    if (rec.docId.startsWith('preview-comment:')) {
      return rec.docId.slice('preview-comment:'.length) || null;
    }
    return null;
  }
  if (rec.scope === 'flock-doc' && typeof rec.flockDocId === 'string') {
    const parts = rec.flockDocId.split(':');
    if (parts.length >= 3 && parts[2]) return parts[2];
    return null;
  }
  return null;
}

const SESSION_ID_FIELD_NAMES = [
  'sessionId',
  'ownerSessionId',
  'targetSessionId',
  'parentSessionId',
] as const;

function collectSessionIdsFromRecord(rec: Record<string, unknown>, found: Set<string>): void {
  for (const key of SESSION_ID_FIELD_NAMES) {
    const val = rec[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      found.add(val.trim());
    }
  }
}

/**
 * Inspects BOTH outer and nested `params`/`message` session ID fields to prevent
 * parameter-shadowing attacks where outer `sessionId` is a granted session while
 * inner `params.sessionId` points to a private session.
 */
function extractAndVerifySessionId(params: Record<string, unknown>): string | undefined {
  const found = new Set<string>();
  collectSessionIdsFromRecord(params, found);
  for (const nestedKey of ['params', 'message', 'request', 'command'] as const) {
    const nested = params[nestedKey];
    if (nested && typeof nested === 'object' && !Array.isArray(nested)) {
      collectSessionIdsFromRecord(nested as Record<string, unknown>, found);
      const deeper = (nested as Record<string, unknown>).params;
      if (deeper && typeof deeper === 'object' && !Array.isArray(deeper)) {
        collectSessionIdsFromRecord(deeper as Record<string, unknown>, found);
      }
    }
  }
  if (found.size > 1) {
    const err = new Error('Conflicting sessionId values across outer and nested parameters') as Error & {
      code: string;
    };
    err.code = 'session_id_mismatch';
    throw err;
  }
  return found.size === 1 ? [...found][0] : undefined;
}

function pinVerifiedSessionId(
  record: Record<string, unknown>,
  verifiedSessionId: string
): Record<string, unknown> {
  const cloned: Record<string, unknown> = { ...record };
  for (const key of SESSION_ID_FIELD_NAMES) {
    if (key in cloned && typeof cloned[key] === 'string') {
      cloned[key] = verifiedSessionId;
    }
  }
  if (cloned.params && typeof cloned.params === 'object' && !Array.isArray(cloned.params)) {
    const inner: Record<string, unknown> = { ...(cloned.params as Record<string, unknown>) };
    for (const key of SESSION_ID_FIELD_NAMES) {
      if (key in inner && typeof inner[key] === 'string') {
        inner[key] = verifiedSessionId;
      }
    }
    if (!('sessionId' in inner)) {
      inner.sessionId = verifiedSessionId;
    }
    cloned.params = inner;
  }
  return cloned;
}

function parseOptionalExecutionEpoch(raw: unknown): number | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'number' || !Number.isSafeInteger(raw) || raw < 0) {
    const err = new Error('Invalid executionEpoch') as Error & { code: string };
    err.code = 'invalid_execution_epoch';
    throw err;
  }
  return raw;
}

interface RemotePeerDataPlaneBinding {
  remoteDeviceId: string;
  workspaceId: string;
  clientPeerId: string;
  hostPeerId: string;
  isSameAccount: boolean;
  grantedSessionIds: Set<string>;
}

/**
 * Host-side Mesh enforcement & execution-dedup gateway sitting strictly in front
 * of the private local CLI IPC sockets:
 * - Enforces same-account vs cross-account MeshGrant & freshness on EVERY call.
 * - Dynamically projects ONLY authorized sessions + minimal workspace stub to teammates.
 * - Claims every mutating/execution request in `MeshSqliteStore.execution_journal`
 *   so path switches & retries execute strictly once with deterministic `userTurnId`.
 */
export class MeshHostCliSidecar {
  private readonly deps: HostBridgeDeps;
  private localDataPlane: LocalDataPlaneHandle | null = null;
  // hostPeerId -> binding
  private readonly dataPlaneBindings = new Map<string, RemotePeerDataPlaneBinding>();

  constructor(deps: HostBridgeDeps) {
    this.deps = deps;
  }

  private ensureLocalDataPlane(): LocalDataPlaneHandle {
    if (this.localDataPlane) return this.localDataPlane;
    if (!this.deps.localHostAdapter.openDataPlane) {
      const err = new Error('Local Data Plane v7 bridge unavailable on this host') as Error & {
        code: string;
      };
      err.code = 'data_plane_unavailable';
      throw err;
    }
    this.localDataPlane = this.deps.localHostAdapter.openDataPlane(
      (frame) => this.handleLocalDataPlaneFrame(frame),
      (connected) => {
        // Notify all bound remote peers of local CLI Data Plane liveness changes
        const notifiedPeers = new Set<string>();
        for (const binding of this.dataPlaneBindings.values()) {
          if (notifiedPeers.has(binding.remoteDeviceId)) continue;
          notifiedPeers.add(binding.remoteDeviceId);
          this.deps.emitPeerTopic?.(binding.remoteDeviceId, MESH_DATA_PLANE_FRAME_TOPIC, {
            kind: 'status',
            connected,
            workspaceId: binding.workspaceId,
          });
        }
      }
    );
    return this.localDataPlane;
  }

  private handleLocalDataPlaneFrame(frame: Record<string, unknown>): void {
    const peerId = typeof frame.peerId === 'string' ? frame.peerId : null;
    if (peerId) {
      const binding = this.dataPlaneBindings.get(peerId);
      if (!binding) return;
      // Re-validate active authorization on every outbound frame for revoked peers/grants
      try {
        const roomSessionId = extractSessionIdFromDataPlaneRoom(frame.room);
        if (!binding.isSameAccount && !roomSessionId) {
          // Cross-account peers may NEVER receive raw workspace-wide `meta` or unscoped room frames
          return;
        }
        this.checkAuth({
          requesterDeviceId: binding.remoteDeviceId,
          workspaceId: binding.workspaceId,
          sessionId: roomSessionId ?? undefined,
          action: 'read',
        });
      } catch {
        this.detachPeerBinding(binding.hostPeerId);
        return;
      }
      this.deps.emitPeerTopic?.(binding.remoteDeviceId, MESH_DATA_PLANE_FRAME_TOPIC, {
        kind: 'frame',
        frame: {
          ...frame,
          peerId: binding.clientPeerId,
        },
      });
      return;
    }

    // Workspace-scoped broadcast (e.g. `presence`): fan out ONLY to authorized same-account peers
    const wsId = typeof frame.workspaceId === 'string' ? frame.workspaceId : null;
    if (!wsId) return;
    const sentTo = new Set<string>();
    for (const binding of this.dataPlaneBindings.values()) {
      if (binding.workspaceId !== wsId || !binding.isSameAccount) continue;
      if (sentTo.has(binding.remoteDeviceId)) continue;
      try {
        this.checkAuth({
          requesterDeviceId: binding.remoteDeviceId,
          workspaceId: wsId,
          action: 'read',
        });
        sentTo.add(binding.remoteDeviceId);
        this.deps.emitPeerTopic?.(binding.remoteDeviceId, MESH_DATA_PLANE_FRAME_TOPIC, {
          kind: 'frame',
          frame,
        });
      } catch {
        this.detachPeerBinding(binding.hostPeerId);
      }
    }
  }

  private detachPeerBinding(hostPeerId: string): void {
    const binding = this.dataPlaneBindings.get(hostPeerId);
    if (!binding) return;
    this.dataPlaneBindings.delete(hostPeerId);
    if (this.localDataPlane?.isConnected()) {
      this.localDataPlane.send({
        protocolVersion: 7,
        type: 'detach',
        workspaceId: binding.workspaceId,
        peerId: binding.hostPeerId,
      });
    }
  }

  /** Synthesizes Data Plane `detach` for all rooms owned by a disconnected or revoked peer. */
  handlePeerDisconnected(remoteDeviceId: string): void {
    for (const [hostPeerId, binding] of [...this.dataPlaneBindings.entries()]) {
      if (binding.remoteDeviceId === remoteDeviceId) {
        this.detachPeerBinding(hostPeerId);
      }
    }
  }

  close(): void {
    for (const hostPeerId of [...this.dataPlaneBindings.keys()]) {
      this.detachPeerBinding(hostPeerId);
    }
    this.localDataPlane?.close();
    this.localDataPlane = null;
  }

  private checkAuth(input: {
    requesterDeviceId: string;
    workspaceId: string;
    sessionId?: string;
    requestedExecutionEpoch?: number;
    action: RequestedMeshAction;
  }) {
    const auth = authorizeMeshRequest({
      state: this.deps.getVerifiedState(),
      hostDeviceId: this.deps.getHostDeviceId(),
      requesterDeviceId: input.requesterDeviceId,
      workspaceId: input.workspaceId,
      sessionId: input.sessionId,
      requestedExecutionEpoch: input.requestedExecutionEpoch,
      action: input.action,
      freshnessAnchor: this.deps.getFreshnessAnchor(),
      now: this.deps.getClock(),
      currentBootId: this.deps.getBootId(),
      hostPolicy: this.deps.getHostPolicy(),
      hostIsActiveCenter: this.deps.isHostActiveCenter(),
    });
    if (!auth.allowed) {
      const err = new Error(`Mesh authorization refused: ${auth.reason}`) as Error & { code: string };
      err.code = auth.reason ?? 'unauthorized';
      throw err;
    }
    return auth;
  }

  async handleRpc(req: {
    requestId: string;
    method: string;
    params: unknown;
    remoteDeviceId: string;
    emitProgress: (data: unknown) => void;
  }): Promise<unknown> {
    const params = (req.params ?? {}) as Record<string, unknown>;
    const state = this.deps.getVerifiedState();
    const hostDeviceId = this.deps.getHostDeviceId();
    const hostPolicy = this.deps.getHostPolicy();
    if (hostPolicy.blockedDeviceIds.has(req.remoteDeviceId)) {
      const err = new Error('Peer device is locally blocked') as Error & { code: string };
      err.code = 'peer_locally_blocked';
      throw err;
    }
    const hostDev = state.devices.get(hostDeviceId);
    const reqDev = state.devices.get(req.remoteDeviceId);
    if (!hostDev || !hostDev.active || !reqDev || !reqDev.active) {
      const err = new Error('Peer device inactive or unknown') as Error & { code: string };
      err.code = 'requester_device_inactive';
      throw err;
    }
    const reqAcc = state.accounts.get(reqDev.accountId);
    const teamRow = this.deps.store.getTeamAccountById(reqDev.accountId);
    if (
      !reqAcc ||
      !reqAcc.active ||
      reqAcc.membershipId !== reqDev.membershipId ||
      (teamRow && teamRow.status !== 'active')
    ) {
      const err = new Error('Requester account is inactive or suspended') as Error & { code: string };
      err.code = 'requester_account_inactive';
      throw err;
    }

    // Status query for a previous requestId (still requires auth on the original workspace/session!)
    if (req.method === 'request/status') {
      const targetReqId = String(params.requestId ?? '');
      const entry = this.deps.store.getExecutionEntry(targetReqId);
      if (!entry || entry.requesterDeviceId !== req.remoteDeviceId) {
        return { found: false };
      }
      this.checkAuth({
        requesterDeviceId: req.remoteDeviceId,
        workspaceId: entry.workspaceId,
        sessionId: entry.sessionId,
        action: 'read',
      });
      return {
        found: true,
        status: entry.status,
        deterministicTurnId: entry.deterministicTurnId,
        result: entry.resultJson ? JSON.parse(entry.resultJson) : null,
        errorCode: entry.errorCode,
      };
    }

    // Filtered workspace & session directory projection (zero ungranted title leaks!)
    if (req.method === 'mesh/list-workspaces') {
      const isSameAccount = reqDev.accountId === hostDev.accountId;
      // Enforce freshness & blocklist BEFORE probing the local CLI daemon!
      if (isSameAccount) {
        this.checkAuth({
          requesterDeviceId: req.remoteDeviceId,
          workspaceId: '__directory_probe__',
          action: 'read',
        });
      } else {
        const grants: MeshGrant[] = listAuthorizedGrantsForAccount({
          state,
          hostDeviceId,
          granteeAccountId: reqDev.accountId,
          nowWallMs: this.deps.getClock().wallMs,
        }).filter((g) => g.capabilities.read);
        if (grants.length === 0) {
          return { hostDeviceId, cliOnline: false, workspaces: [] };
        }
        // Verify cross-account 15m freshness anchor before calling localHostAdapter
        this.checkAuth({
          requesterDeviceId: req.remoteDeviceId,
          workspaceId: grants[0]!.scope.workspaceId,
          action: 'read',
        });
      }

      const info = await this.deps.localHostAdapter.getHostInfo();

      if (isSameAccount) {
        const result = [];
        for (const ws of info.workspaces) {
          this.checkAuth({
            requesterDeviceId: req.remoteDeviceId,
            workspaceId: ws.workspaceId,
            action: 'read',
          });
          const sessions = info.cliOnline
            ? await this.deps.localHostAdapter.listSessions(ws.workspaceId).catch(() => [])
            : [];
          result.push({
            ...ws,
            hostDeviceId,
            cliOnline: info.cliOnline,
            sessions,
          });
        }
        return { hostDeviceId, machineId: info.machineId, cliOnline: info.cliOnline, workspaces: result };
      }

      // Cross-account: project ONLY granted workspaces & granted sessions (minimal workspace stub!)
      const grants: MeshGrant[] = listAuthorizedGrantsForAccount({
        state,
        hostDeviceId,
        granteeAccountId: reqDev.accountId,
        nowWallMs: this.deps.getClock().wallMs,
      }).filter((g) => g.capabilities.read);

      const projected = [];
      for (const ws of info.workspaces) {
        const wsGrants = grants.filter((g) => g.scope.workspaceId === ws.workspaceId);
        if (wsGrants.length === 0) continue;
        this.checkAuth({
          requesterDeviceId: req.remoteDeviceId,
          workspaceId: ws.workspaceId,
          action: 'read',
        });
        const allSessions = info.cliOnline
          ? await this.deps.localHostAdapter.listSessions(ws.workspaceId).catch(() => [])
          : [];
        const visibleSessions = allSessions.filter((s) =>
          wsGrants.some((g) => grantCoversSession(g, ws.workspaceId, s.sessionId))
        );
        projected.push({
          workspaceId: ws.workspaceId,
          name: ws.name,
          slug: ws.slug,
          hostDeviceId,
          cliOnline: info.cliOnline,
          minimalStub: true,
          sessions: visibleSessions,
        });
      }
      return { hostDeviceId, machineId: info.machineId, cliOnline: info.cliOnline, workspaces: projected };
    }

    if (req.method === 'session/history-read') {
      const workspaceId = String(params.workspaceId ?? '');
      const sessionId = String(params.sessionId ?? '');
      this.checkAuth({
        requesterDeviceId: req.remoteDeviceId,
        workspaceId,
        sessionId,
        action: 'read',
      });
      const history = await this.deps.localHostAdapter.readSessionHistory(workspaceId, sessionId);
      return { workspaceId, sessionId, history };
    }

    if (req.method === 'session/chat' || req.method === 'session/dispatch-turn') {
      const workspaceId = String(params.workspaceId ?? '');
      const sessionId = String(params.sessionId ?? '');
      const text = String(params.text ?? '');
      const rawEpoch = params.executionEpoch;
      if (
        rawEpoch !== undefined &&
        (typeof rawEpoch !== 'number' || !Number.isSafeInteger(rawEpoch) || rawEpoch < 0)
      ) {
        const err = new Error('Invalid executionEpoch') as Error & { code: string };
        err.code = 'invalid_execution_epoch';
        throw err;
      }
      const executionEpoch = rawEpoch ?? 0;

      const auth = this.checkAuth({
        requesterDeviceId: req.remoteDeviceId,
        workspaceId,
        sessionId,
        requestedExecutionEpoch: executionEpoch,
        action: 'execute',
      });

      const payloadSha256 = sha256Hex(
        JSON.stringify({ workspaceId, sessionId, text, executionEpoch })
      );
      const claimed = this.deps.store.claimExecution({
        requestId: req.requestId,
        networkId: state.networkId,
        targetDeviceId: hostDeviceId,
        requesterDeviceId: req.remoteDeviceId,
        workspaceId,
        sessionId,
        executionEpoch,
        method: req.method,
        payloadSha256,
      });

      if (claimed.outcome === 'conflict') {
        const err = new Error('Request ID conflict with mismatched payload') as Error & { code: string };
        err.code = 'request_payload_conflict';
        throw err;
      }
      if (claimed.outcome === 'duplicate') {
        if (claimed.entry.status === 'completed' && claimed.entry.resultJson) {
          return {
            ...(JSON.parse(claimed.entry.resultJson) as Record<string, unknown>),
            deduplicated: true,
          };
        }
        return {
          status: claimed.entry.status,
          userTurnId: claimed.entry.deterministicTurnId,
          deduplicated: true,
        };
      }

      req.emitProgress({ status: 'delivered', requestId: req.requestId });
      req.emitProgress({
        status: 'started',
        requestId: req.requestId,
        userTurnId: claimed.entry.deterministicTurnId,
      });

      try {
        const execRes = await this.deps.localHostAdapter.sendSessionChat({
          workspaceId,
          sessionId,
          userTurnId: claimed.entry.deterministicTurnId,
          text,
          requesterAccountId: reqDev.accountId,
          requireOwnerToolApproval: auth.requireOwnerToolApproval,
        });
        const finalResult = {
          status: 'completed' as const,
          requestId: req.requestId,
          userTurnId: execRes.userTurnId,
          sessionId: execRes.sessionId,
          requireOwnerToolApproval: auth.requireOwnerToolApproval === true,
        };
        this.deps.store.completeExecution(req.requestId, finalResult);
        return finalResult;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        this.deps.store.rejectExecution(req.requestId, 'execution_failed', msg);
        throw err;
      }
    }

    if (req.method === 'session/cancel') {
      const workspaceId = String(params.workspaceId ?? '');
      const sessionId = String(params.sessionId ?? '');
      const rawEpoch = params.executionEpoch;
      if (
        rawEpoch !== undefined &&
        (typeof rawEpoch !== 'number' || !Number.isSafeInteger(rawEpoch) || rawEpoch < 0)
      ) {
        const err = new Error('Invalid executionEpoch') as Error & { code: string };
        err.code = 'invalid_execution_epoch';
        throw err;
      }
      this.checkAuth({
        requesterDeviceId: req.remoteDeviceId,
        workspaceId,
        sessionId,
        requestedExecutionEpoch: rawEpoch,
        action: 'execute',
      });
      return await this.deps.localHostAdapter.cancelSession({ workspaceId, sessionId });
    }

    if (req.method === 'file/preview') {
      const workspaceId = String(params.workspaceId ?? '');
      const sessionId = String(params.sessionId ?? '');
      const relativePath = validateSafeRelativePreviewPath(String(params.relativePath ?? ''));
      this.checkAuth({
        requesterDeviceId: req.remoteDeviceId,
        workspaceId,
        sessionId,
        action: 'hostFiles',
      });
      if (!this.deps.localHostAdapter.previewFile) {
        const err = new Error('File preview unsupported by local host') as Error & { code: string };
        err.code = 'unsupported';
        throw err;
      }
      return await this.deps.localHostAdapter.previewFile({
        workspaceId,
        sessionId,
        relativePath,
      });
    }

    if (isDisabledRemoteFeatureMethod(req.method)) {
      const err = new Error(`Method ${req.method} is disabled by LodyNest Web/Mesh policy`) as Error & {
        code: string;
      };
      err.code = 'method_disabled_by_policy';
      throw err;
    }

    if (req.method === 'cli/data-plane/open') {
      const workspaceId = String(params.workspaceId ?? '');
      const clientPeerId = String(params.peerId ?? 'default');
      const isSameAccount = reqDev.accountId === hostDev.accountId;
      this.checkAuth({
        requesterDeviceId: req.remoteDeviceId,
        workspaceId,
        action: 'read',
      });
      const hostPeerId = `mesh:${req.remoteDeviceId.slice(0, 12)}:${clientPeerId}`;
      const grantedSessionIds = new Set<string>();
      if (!isSameAccount) {
        const grants = listAuthorizedGrantsForAccount({
          state,
          hostDeviceId,
          granteeAccountId: reqDev.accountId,
          nowWallMs: this.deps.getClock().wallMs,
        }).filter((g) => g.capabilities.read && g.scope.workspaceId === workspaceId);
        const allSessions = await this.deps.localHostAdapter.listSessions(workspaceId);
        for (const s of allSessions) {
          if (grants.some((g) => grantCoversSession(g, workspaceId, s.sessionId))) {
            grantedSessionIds.add(s.sessionId);
          }
        }
      }
      this.dataPlaneBindings.set(hostPeerId, {
        remoteDeviceId: req.remoteDeviceId,
        workspaceId,
        clientPeerId,
        hostPeerId,
        isSameAccount,
        grantedSessionIds,
      });
      const dp = this.deps.localHostAdapter.openDataPlane ? this.ensureLocalDataPlane() : null;
      return {
        ok: true,
        connected: dp?.isConnected() ?? false,
        projectedOnly: !isSameAccount,
      };
    }

    if (req.method === 'cli/data-plane/send') {
      const frame = (params.frame ?? {}) as Record<string, unknown>;
      const workspaceId = String(frame.workspaceId ?? params.workspaceId ?? '');
      const clientPeerId = String(frame.peerId ?? params.peerId ?? 'default');
      const hostPeerId = `mesh:${req.remoteDeviceId.slice(0, 12)}:${clientPeerId}`;
      const isSameAccount = reqDev.accountId === hostDev.accountId;

      const frameType = String(frame.type ?? '');
      const room = frame.room as { scope?: string; docId?: string; flockDocId?: string } | undefined;

      // Cross-account zero-leakage projection: NEVER pass raw `meta` room to local CLI!
      if (!isSameAccount) {
        if (room?.scope === 'meta') {
          this.checkAuth({
            requesterDeviceId: req.remoteDeviceId,
            workspaceId,
            action: 'read',
          });
          if (frameType === 'join') {
            const grants = listAuthorizedGrantsForAccount({
              state,
              hostDeviceId,
              granteeAccountId: reqDev.accountId,
              nowWallMs: this.deps.getClock().wallMs,
            }).filter((g) => g.capabilities.read && g.scope.workspaceId === workspaceId);
            const allSessions = await this.deps.localHostAdapter.listSessions(workspaceId);
            const visibleSessions = allSessions.filter((s) =>
              grants.some((g) => grantCoversSession(g, workspaceId, s.sessionId))
            );
            this.deps.emitPeerTopic?.(req.remoteDeviceId, MESH_DATA_PLANE_FRAME_TOPIC, {
              kind: 'projected-meta',
              workspaceId,
              peerId: clientPeerId,
              sessions: visibleSessions,
            });
            return { ok: true, projected: true, sessionCount: visibleSessions.length };
          }
          // Reject cross-account writes to workspace-wide `meta` room
          const err = new Error('Cross-account peers cannot mutate workspace meta room') as Error & {
            code: string;
          };
          err.code = 'cross_account_meta_forbidden';
          throw err;
        }

        const roomSessionId = extractSessionIdFromDataPlaneRoom(room);
        if (!roomSessionId && frameType !== 'detach' && frameType !== 'ping') {
          const err = new Error('Cross-account Data Plane access requires a granted session room') as Error & {
            code: string;
          };
          err.code = 'cross_account_room_denied';
          throw err;
        }
        const requiredAction: RequestedMeshAction =
          frameType === 'update' || frameType === 'doc-update' || frameType === 'flock-json'
            ? 'propose'
            : 'read';
        if (roomSessionId) {
          this.checkAuth({
            requesterDeviceId: req.remoteDeviceId,
            workspaceId,
            sessionId: roomSessionId,
            action: requiredAction,
          });
        }
      } else {
        this.checkAuth({
          requesterDeviceId: req.remoteDeviceId,
          workspaceId,
          action: 'read',
        });
      }

      if (!this.dataPlaneBindings.has(hostPeerId)) {
        this.dataPlaneBindings.set(hostPeerId, {
          remoteDeviceId: req.remoteDeviceId,
          workspaceId,
          clientPeerId,
          hostPeerId,
          isSameAccount,
          grantedSessionIds: new Set(),
        });
      }
      const dp = this.ensureLocalDataPlane();
      dp.send({
        ...frame,
        workspaceId,
        peerId: hostPeerId,
      });
      return { ok: true };
    }

    if (req.method === 'cli/data-plane/close') {
      const clientPeerId = String(params.peerId ?? 'default');
      const hostPeerId = `mesh:${req.remoteDeviceId.slice(0, 12)}:${clientPeerId}`;
      this.detachPeerBinding(hostPeerId);
      return { ok: true };
    }

    if (req.method === 'cli/session-control/send') {
      const workspaceId = String(params.workspaceId ?? '');
      const message = (params.message ?? {}) as Record<string, unknown>;
      const msgType = String(message.type ?? '');
      if (!msgType || isDisabledRemoteFeatureMethod(msgType)) {
        const err = new Error(`Session control type ${msgType} is disabled`) as Error & { code: string };
        err.code = 'method_disabled_by_policy';
        throw err;
      }
      const isSameAccount = reqDev.accountId === hostDev.accountId;
      const sessionId = extractAndVerifySessionId({ ...params, message });
      const requestedExecutionEpoch = parseOptionalExecutionEpoch(
        message.executionEpoch ?? params.executionEpoch
      );

      let action: RequestedMeshAction;
      if (isSameAccount) {
        action = SAME_ACCOUNT_READ_SESSION_CONTROL_TYPES.has(msgType) ? 'read' : 'execute';
      } else {
        if (!sessionId) {
          const err = new Error('Cross-account session control requires an explicit granted sessionId') as Error & {
            code: string;
          };
          err.code = 'cross_account_session_required';
          throw err;
        }
        if (CROSS_ACCOUNT_READ_SESSION_CONTROL_TYPES.has(msgType)) {
          action = 'read';
        } else if (CROSS_ACCOUNT_EXECUTE_SESSION_CONTROL_TYPES.has(msgType)) {
          action = 'execute';
        } else {
          const err = new Error(`Cross-account session control type "${msgType}" is not permitted`) as Error & {
            code: string;
          };
          err.code = 'cross_account_method_denied';
          throw err;
        }
      }

      const auth = this.checkAuth({
        requesterDeviceId: req.remoteDeviceId,
        workspaceId,
        sessionId,
        requestedExecutionEpoch: action === 'execute' ? requestedExecutionEpoch : undefined,
        action,
      });
      if (!this.deps.localHostAdapter.sendRawSessionControl) {
        const err = new Error('Raw session control bridge unavailable on this host') as Error & {
          code: string;
        };
        err.code = 'unsupported';
        throw err;
      }
      const sanitizedMsg = sessionId ? pinVerifiedSessionId(message, sessionId) : { ...message };
      return await this.deps.localHostAdapter.sendRawSessionControl(
        {
          ...sanitizedMsg,
          workspaceId,
          ...(action === 'execute' && auth.requireOwnerToolApproval
            ? { requireOwnerToolApproval: true }
            : {}),
        },
        (chunk) => req.emitProgress(chunk)
      );
    }

    if (req.method === 'cli/automation-control/send') {
      const workspaceId = String(params.workspaceId ?? '');
      const command = (params.command ?? {}) as Record<string, unknown>;
      const isSameAccount = reqDev.accountId === hostDev.accountId;
      const sessionId = extractAndVerifySessionId({ ...params, command });
      const requestedExecutionEpoch = parseOptionalExecutionEpoch(
        command.executionEpoch ?? params.executionEpoch
      );
      const cmdType = String(command.type ?? '');
      const action: RequestedMeshAction =
        cmdType === 'list' || cmdType === 'settings' ? 'read' : 'execute';
      const auth = this.checkAuth({
        requesterDeviceId: req.remoteDeviceId,
        workspaceId,
        sessionId,
        requestedExecutionEpoch: action === 'execute' ? requestedExecutionEpoch : undefined,
        action,
      });
      if (!isSameAccount && auth.matchedGrant?.scope.kind !== 'workspace') {
        const err = new Error('Cross-account automation control requires a workspace-scoped grant') as Error & {
          code: string;
        };
        err.code = 'cross_account_workspace_grant_required';
        throw err;
      }
      if (!this.deps.localHostAdapter.sendRawAutomationControl) {
        const err = new Error('Automation control unavailable on this host') as Error & { code: string };
        err.code = 'unsupported';
        throw err;
      }
      const sanitizedCmd =
        sessionId && cmdType !== 'cancel' && cmdType !== 'show'
          ? pinVerifiedSessionId(command, sessionId)
          : { ...command };
      if (cmdType === 'cancel' || cmdType === 'show') {
        delete sanitizedCmd.sessionId;
      }
      return await this.deps.localHostAdapter.sendRawAutomationControl({
        workspaceId,
        command: {
          ...sanitizedCmd,
          ...(action === 'execute' && auth.requireOwnerToolApproval
            ? { requireOwnerToolApproval: true }
            : {}),
        },
      });
    }

    if (req.method === 'cli/machine-rpc/send') {
      const rpcRequest = (params.request ?? params) as Record<string, unknown>;
      const rpcMethod = String(rpcRequest.method ?? '');
      if (!rpcMethod || isDisabledRemoteFeatureMethod(rpcMethod)) {
        const err = new Error(`Machine RPC method "${rpcMethod}" is disabled by policy`) as Error & {
          code: string;
        };
        err.code = 'method_disabled_by_policy';
        throw err;
      }
      const workspaceId = String(rpcRequest.workspaceId ?? params.workspaceId ?? '');
      const isSameAccount = reqDev.accountId === hostDev.accountId;
      const sessionId = extractAndVerifySessionId(rpcRequest);
      const requestedExecutionEpoch = parseOptionalExecutionEpoch(
        rpcRequest.executionEpoch ?? params.executionEpoch
      );

      let requireOwnerToolApproval = false;
      if (isSameAccount) {
        const action = classifySameAccountMachineRpcAction(rpcMethod, rpcRequest);
        this.checkAuth({
          requesterDeviceId: req.remoteDeviceId,
          workspaceId,
          sessionId,
          requestedExecutionEpoch: action === 'execute' ? requestedExecutionEpoch : undefined,
          action,
        });
      } else {
        if (!sessionId) {
          const err = new Error('Cross-account Machine RPC requires an explicit granted sessionId') as Error & {
            code: string;
          };
          err.code = 'cross_account_session_required';
          throw err;
        }
        // Strict Fail-Closed method classification for cross-account peers
        if (CROSS_ACCOUNT_READ_MACHINE_RPC_METHODS.has(rpcMethod)) {
          this.checkAuth({
            requesterDeviceId: req.remoteDeviceId,
            workspaceId,
            sessionId,
            action: 'read',
          });
        } else if (CROSS_ACCOUNT_HOST_FILES_READ_MACHINE_RPC_METHODS.has(rpcMethod)) {
          this.checkAuth({
            requesterDeviceId: req.remoteDeviceId,
            workspaceId,
            sessionId,
            action: 'hostFiles',
          });
        } else if (WRITE_MACHINE_RPC_METHODS.has(rpcMethod) && !rpcMethod.startsWith('machine/')) {
          if (rpcMethod.startsWith('file/') || rpcMethod.startsWith('code-collab/')) {
            this.checkAuth({
              requesterDeviceId: req.remoteDeviceId,
              workspaceId,
              sessionId,
              action: 'hostFiles',
            });
          }
          const execAuth = this.checkAuth({
            requesterDeviceId: req.remoteDeviceId,
            workspaceId,
            sessionId,
            requestedExecutionEpoch,
            action: 'execute',
          });
          requireOwnerToolApproval = Boolean(execAuth.requireOwnerToolApproval);
        } else {
          const err = new Error(`Cross-account Machine RPC method "${rpcMethod}" is not permitted`) as Error & {
            code: string;
          };
          err.code = 'cross_account_method_denied';
          throw err;
        }
      }

      if (!this.deps.localHostAdapter.sendRawMachineRpc) {
        const err = new Error('Raw Machine RPC bridge unavailable on this host') as Error & {
          code: string;
        };
        err.code = 'unsupported';
        throw err;
      }
      const sanitizedReq = sessionId ? pinVerifiedSessionId(rpcRequest, sessionId) : { ...rpcRequest };
      return await this.deps.localHostAdapter.sendRawMachineRpc({
        ...sanitizedReq,
        workspaceId,
        ...(requireOwnerToolApproval ? { requireOwnerToolApproval: true } : {}),
      });
    }

    if (req.method === 'cli/local-project/control') {
      const workspaceId = String(params.workspaceId ?? '');
      const controlReq = (params.request ?? params) as Record<string, unknown>;
      const opType = String(controlReq.type ?? '');
      if (!opType || opType === 'selectDirectory') {
        const err = new Error('OS directory picker is unavailable remotely') as Error & {
          code: string;
        };
        err.code = 'method_disabled_by_policy';
        throw err;
      }
      const isSameAccount = reqDev.accountId === hostDev.accountId;
      const sessionId = extractAndVerifySessionId(controlReq);
      const isReadOnly = READ_ONLY_LOCAL_PROJECT_OPS.has(opType);

      let requireOwnerToolApproval = false;
      const requestedExecutionEpoch = parseOptionalExecutionEpoch(
        controlReq.executionEpoch ?? params.executionEpoch
      );
      if (isSameAccount) {
        this.checkAuth({
          requesterDeviceId: req.remoteDeviceId,
          workspaceId,
          sessionId,
          requestedExecutionEpoch: isReadOnly ? undefined : requestedExecutionEpoch,
          action: isReadOnly ? 'read' : 'execute',
        });
      } else {
        const hostFilesAuth = this.checkAuth({
          requesterDeviceId: req.remoteDeviceId,
          workspaceId,
          sessionId,
          action: 'hostFiles',
        });
        if (hostFilesAuth.matchedGrant?.scope.kind !== 'workspace') {
          const err = new Error('Cross-account local project control requires a workspace-scoped grant') as Error & {
            code: string;
          };
          err.code = 'cross_account_workspace_grant_required';
          throw err;
        }
        if (!isReadOnly) {
          const execAuth = this.checkAuth({
            requesterDeviceId: req.remoteDeviceId,
            workspaceId,
            sessionId,
            requestedExecutionEpoch,
            action: 'execute',
          });
          if (execAuth.matchedGrant?.scope.kind !== 'workspace') {
            const err = new Error('Cross-account local project mutation requires a workspace-scoped grant') as Error & {
              code: string;
            };
            err.code = 'cross_account_workspace_grant_required';
            throw err;
          }
          requireOwnerToolApproval = Boolean(execAuth.requireOwnerToolApproval);
        }
      }
      if (!this.deps.localHostAdapter.sendRawLocalProjectControl) {
        const err = new Error('Local project control unavailable on this host') as Error & {
          code: string;
        };
        err.code = 'unsupported';
        throw err;
      }
      const sanitizedCtrl = sessionId ? pinVerifiedSessionId(controlReq, sessionId) : { ...controlReq };
      if (LOCAL_PROJECT_NO_WORKSPACE_ID_TYPES.has(opType)) {
        delete sanitizedCtrl.workspaceId;
      } else if (workspaceId) {
        sanitizedCtrl.workspaceId = workspaceId;
      }
      return await this.deps.localHostAdapter.sendRawLocalProjectControl({
        ...sanitizedCtrl,
        ...(requireOwnerToolApproval ? { requireOwnerToolApproval: true } : {}),
      });
    }

    const err = new Error(`Unknown Mesh host RPC method: ${req.method}`) as Error & { code: string };
    err.code = 'method_not_found';
    throw err;
  }
}
