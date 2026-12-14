import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';

export type MeshLinkKind = 'direct' | 'relay';

export interface MeshFrameEndpoint {
  readonly isOpen: boolean;
  send(jsonText: string): void;
  close(code?: number, reason?: string): void;
  onMessage(listener: (jsonText: string) => void): () => void;
  onClose(listener: () => void): () => void;
}

export interface MeshRpcRequestFrame {
  t: 'rpc_req';
  requestId: string;
  method: string;
  params: unknown;
  /** Optional immutable signed envelope preserved verbatim across path switches. */
  signedEnvelope?: unknown;
}

export interface MeshRpcProgressFrame {
  t: 'rpc_progress';
  requestId: string;
  seq: number;
  data: unknown;
}

export interface MeshRpcResponseFrame {
  t: 'rpc_res';
  requestId: string;
  ok: boolean;
  result?: unknown;
  errorCode?: string;
  errorMessage?: string;
}

export interface MeshEventFrame {
  t: 'event';
  topic: string;
  payload: unknown;
}

export interface MeshPingFrame {
  t: 'ping';
  id: string;
}

export interface MeshPongFrame {
  t: 'pong';
  id: string;
}

export type MeshLinkFrame =
  | MeshRpcRequestFrame
  | MeshRpcProgressFrame
  | MeshRpcResponseFrame
  | MeshEventFrame
  | MeshPingFrame
  | MeshPongFrame;

export type MeshRpcRequestHandler = (
  req: {
    requestId: string;
    method: string;
    params: unknown;
    signedEnvelope?: unknown;
    remoteDeviceId: string;
    linkKind: MeshLinkKind;
    emitProgress: (data: unknown) => void;
  }
) => Promise<unknown>;

interface PendingCall {
  method: string;
  timeoutMs: number;
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  onProgress?: (data: unknown, seq: number) => void;
  timer: ReturnType<typeof setTimeout>;
}

/**
 * Symmetric full-duplex multiplexed RPC + event channel (`MeshFrameLink`).
 *
 * Crucially, BOTH the outbound dialer AND the inbound listener run the exact
 * same bidirectional dispatcher on one authenticated connection — so when an
 * outbound-only device B dials reachable device A, A can immediately invoke
 * RPCs and push updates back to B over that single connection.
 */
export class MeshFrameLink extends EventEmitter {
  readonly remoteDeviceId: string;
  readonly kind: MeshLinkKind;
  readonly createdAt: number;
  private readonly endpoint: MeshFrameEndpoint;
  private readonly pending = new Map<string, PendingCall>();
  private requestHandler: MeshRpcRequestHandler | null = null;
  private readonly eventListeners = new Map<string, Set<(payload: unknown) => void>>();
  private lastActivityAt: number;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private disposed = false;
  private readonly unsubMessage: () => void;
  private readonly unsubClose: () => void;

  constructor(options: {
    remoteDeviceId: string;
    kind: MeshLinkKind;
    endpoint: MeshFrameEndpoint;
    heartbeatIntervalMs?: number;
  }) {
    super();
    this.remoteDeviceId = options.remoteDeviceId;
    this.kind = options.kind;
    this.endpoint = options.endpoint;
    this.createdAt = Date.now();
    this.lastActivityAt = this.createdAt;

    this.unsubMessage = this.endpoint.onMessage((text) => this.handleIncoming(text));
    this.unsubClose = this.endpoint.onClose(() => this.handleClosed());

    const hbMs = options.heartbeatIntervalMs ?? 20_000;
    if (hbMs > 0) {
      this.pingTimer = setInterval(() => {
        if (!this.isOpen) return;
        if (Date.now() - this.lastActivityAt > hbMs * 2.5) {
          this.close(1006, 'heartbeat_timeout');
          return;
        }
        try {
          this.sendFrame({ t: 'ping', id: crypto.randomBytes(6).toString('hex') });
        } catch {
          this.close(1006, 'heartbeat_failed');
        }
      }, hbMs);
      this.pingTimer.unref();
    }
  }

  get isOpen(): boolean {
    return !this.disposed && this.endpoint.isOpen;
  }

  get idleMs(): number {
    return Date.now() - this.lastActivityAt;
  }

  setRequestHandler(handler: MeshRpcRequestHandler): void {
    this.requestHandler = handler;
  }

  onTopic(topic: string, listener: (payload: unknown) => void): () => void {
    let set = this.eventListeners.get(topic);
    if (!set) {
      set = new Set();
      this.eventListeners.set(topic, set);
    }
    set.add(listener);
    return () => {
      set?.delete(listener);
      if (set && set.size === 0) this.eventListeners.delete(topic);
    };
  }

  emitTopic(topic: string, payload: unknown): void {
    this.sendFrame({ t: 'event', topic, payload });
  }

  request<T = unknown>(
    method: string,
    params: unknown,
    options?: {
      requestId?: string;
      signedEnvelope?: unknown;
      timeoutMs?: number;
      onProgress?: (data: unknown, seq: number) => void;
    }
  ): Promise<T> {
    if (!this.isOpen) {
      return Promise.reject(new Error(`MeshFrameLink to ${this.remoteDeviceId} is closed`));
    }
    const requestId = options?.requestId ?? crypto.randomUUID();
    if (this.pending.has(requestId)) {
      return Promise.reject(new Error(`Duplicate in-flight Mesh RPC requestId: ${requestId}`));
    }
    const timeoutMs = options?.timeoutMs ?? 30_000;

    return new Promise<T>((resolve, reject) => {
      const armTimer = () => {
        const timer = setTimeout(() => {
          this.pending.delete(requestId);
          reject(new Error(`Mesh RPC timeout (${method}, id=${requestId})`));
        }, timeoutMs);
        timer.unref();
        return timer;
      };
      const timer = armTimer();

      this.pending.set(requestId, {
        method,
        timeoutMs,
        resolve: resolve as (v: unknown) => void,
        reject,
        onProgress: options?.onProgress,
        timer,
      });

      try {
        this.sendFrame({
          t: 'rpc_req',
          requestId,
          method,
          params,
          ...(options?.signedEnvelope !== undefined
            ? { signedEnvelope: options.signedEnvelope }
            : {}),
        });
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(requestId);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  close(code = 1000, reason = 'normal'): void {
    if (this.disposed) return;
    this.endpoint.close(code, reason);
    this.handleClosed();
  }

  private sendFrame(frame: MeshLinkFrame): void {
    if (!this.isOpen) throw new Error('Link closed');
    this.endpoint.send(JSON.stringify(frame));
  }

  private handleIncoming(raw: string): void {
    this.lastActivityAt = Date.now();
    let frame: MeshLinkFrame;
    try {
      frame = JSON.parse(raw) as MeshLinkFrame;
    } catch {
      return;
    }
    if (!frame || typeof frame !== 'object' || typeof frame.t !== 'string') return;

    switch (frame.t) {
      case 'ping':
        try {
          this.sendFrame({ t: 'pong', id: frame.id });
        } catch {
          // Ignore send failure
        }
        return;
      case 'pong':
        return;
      case 'event': {
        const listeners = this.eventListeners.get(frame.topic);
        if (listeners) {
          for (const listener of listeners) {
            try {
              listener(frame.payload);
            } catch {
              // Isolate listener failure
            }
          }
        }
        this.emit('event', frame.topic, frame.payload);
        return;
      }
      case 'rpc_progress': {
        const call = this.pending.get(frame.requestId);
        if (call) {
          // Renew silence deadline on every streamed progress frame (matches upstream Streams RPC).
          clearTimeout(call.timer);
          const nextTimer = setTimeout(() => {
            this.pending.delete(frame.requestId);
            call.reject(new Error(`Mesh RPC timeout (${call.method}, id=${frame.requestId})`));
          }, call.timeoutMs);
          nextTimer.unref();
          call.timer = nextTimer;
          if (call.onProgress) {
            try {
              call.onProgress(frame.data, frame.seq);
            } catch {
              // Isolate progress listener error
            }
          }
        }
        return;
      }
      case 'rpc_res': {
        const call = this.pending.get(frame.requestId);
        if (!call) return;
        this.pending.delete(frame.requestId);
        clearTimeout(call.timer);
        if (frame.ok) {
          call.resolve(frame.result);
        } else {
          const err = new Error(frame.errorMessage || frame.errorCode || 'mesh_rpc_failed') as Error & {
            code?: string;
          };
          if (frame.errorCode) err.code = frame.errorCode;
          call.reject(err);
        }
        return;
      }
      case 'rpc_req': {
        void this.dispatchIncomingRequest(frame);
        return;
      }
    }
  }

  private async dispatchIncomingRequest(frame: MeshRpcRequestFrame): Promise<void> {
    if (!this.requestHandler) {
      this.trySend({
        t: 'rpc_res',
        requestId: frame.requestId,
        ok: false,
        errorCode: 'no_handler',
        errorMessage: `Peer has no handler for ${frame.method}`,
      });
      return;
    }
    let progressSeq = 0;
    try {
      const result = await this.requestHandler({
        requestId: frame.requestId,
        method: frame.method,
        params: frame.params,
        signedEnvelope: frame.signedEnvelope,
        remoteDeviceId: this.remoteDeviceId,
        linkKind: this.kind,
        emitProgress: (data) => {
          this.trySend({
            t: 'rpc_progress',
            requestId: frame.requestId,
            seq: progressSeq++,
            data,
          });
        },
      });
      this.trySend({
        t: 'rpc_res',
        requestId: frame.requestId,
        ok: true,
        result,
      });
    } catch (err) {
      const typed = err as Error & { code?: string };
      this.trySend({
        t: 'rpc_res',
        requestId: frame.requestId,
        ok: false,
        errorCode: typed.code ?? 'rpc_error',
        errorMessage: typed.message || String(err),
      });
    }
  }

  private trySend(frame: MeshLinkFrame): void {
    if (!this.isOpen) return;
    try {
      this.sendFrame(frame);
    } catch {
      // Ignore closed link
    }
  }

  private handleClosed(): void {
    if (this.disposed) return;
    this.disposed = true;
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
    this.unsubMessage();
    this.unsubClose();
    for (const [id, call] of this.pending) {
      clearTimeout(call.timer);
      call.reject(new Error(`MeshFrameLink closed while waiting for ${id}`));
    }
    this.pending.clear();
    this.emit('close');
  }
}
