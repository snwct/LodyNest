/**
 * Same-origin authenticated WebSocket client for `/web/v1/bridge`.
 *
 * Handles multiplexed `ipc_invoke` / `ipc_result`, `ipc_send`, and `ipc_push`,
 * reconnects automatically on transient network blips, and immediately redirects
 * back to `/` (Login Gate) if the server closes the socket with code `4001`
 * (session revoked, idle timeout, or Web disabled).
 */

export type BridgeConnectionState = 'connecting' | 'connected' | 'reconnecting' | 'unauthorized';

interface PendingInvoke {
  channel: string;
  timeoutMs: number;
  sessionControlRequestId?: string;
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

const DEFAULT_INVOKE_TIMEOUT_MS = 35_000;
const PING_INTERVAL_MS = 25_000;
const PONG_TIMEOUT_MS = 8_000;
const MAX_RECONNECT_DELAY_MS = 10_000;

export class MeshWebBridgeClient {
  private ws: WebSocket | null = null;
  private state: BridgeConnectionState = 'connecting';
  private pending = new Map<string, PendingInvoke>();
  private pushListeners = new Map<string, Set<(payload: unknown) => void>>();
  private stateListeners = new Set<(state: BridgeConnectionState) => void>();
  private openWaiters: Array<{ resolve: () => void; reject: (err: Error) => void }> = [];
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private pongTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectAttempts = 0;
  private disposed = false;
  private subscribedChannels = new Map<string, unknown>();
  private authProbeInFlight = false;
  private lifecycleBound = false;

  private readonly handleVisibilityOrOnline = (): void => {
    if (this.disposed || this.state === 'unauthorized') return;
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.sendPing();
      return;
    }
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
      this.reconnectAttempts = 0;
      this.connect();
    } else if (!this.ws) {
      this.reconnectAttempts = 0;
      this.connect();
    }
  };

  private bindLifecycleListeners(): void {
    if (this.lifecycleBound) return;
    this.lifecycleBound = true;
    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
      document.addEventListener('visibilitychange', this.handleVisibilityOrOnline);
    }
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('online', this.handleVisibilityOrOnline);
    }
  }

  private unbindLifecycleListeners(): void {
    if (!this.lifecycleBound) return;
    this.lifecycleBound = false;
    if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
      document.removeEventListener('visibilitychange', this.handleVisibilityOrOnline);
    }
    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('online', this.handleVisibilityOrOnline);
    }
  }

  start(): void {
    if (this.disposed) return;
    this.bindLifecycleListeners();
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return;
    }
    this.connect();
  }

  getState(): BridgeConnectionState {
    return this.state;
  }

  onStateChange(listener: (state: BridgeConnectionState) => void): () => void {
    this.stateListeners.add(listener);
    listener(this.state);
    return () => {
      this.stateListeners.delete(listener);
    };
  }

  private setState(next: BridgeConnectionState): void {
    if (this.state === next) return;
    this.state = next;
    for (const listener of this.stateListeners) {
      try {
        listener(next);
      } catch {
        // Ignore listener errors
      }
    }
  }

  private getBridgeUrl(): string {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${window.location.host}/web/v1/bridge`;
  }

  private connect(): void {
    if (this.disposed) return;
    this.clearTimers();
    this.setState(this.reconnectAttempts === 0 ? 'connecting' : 'reconnecting');

    let ws: WebSocket;
    try {
      ws = new WebSocket(this.getBridgeUrl());
    } catch (err) {
      this.scheduleReconnect();
      this.rejectOpenWaiters(err instanceof Error ? err : new Error(String(err)));
      return;
    }
    this.ws = ws;

    let opened = false;
    ws.addEventListener('open', () => {
      if (this.ws !== ws) return;
      opened = true;
      this.reconnectAttempts = 0;
      this.setState('connected');
      this.resolveOpenWaiters();
      // Re-subscribe stateful push channels with their latest payload after connect/reconnect
      for (const [ch, payload] of this.subscribedChannels) {
        this.rawSend({ t: 'ipc_send', channel: ch, payload });
      }
      this.pingTimer = setInterval(() => {
        this.sendPing();
      }, PING_INTERVAL_MS);
    });

    ws.addEventListener('message', (evt) => {
      this.clearPongTimer();
      if (typeof evt.data !== 'string') return;
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(evt.data) as Record<string, unknown>;
      } catch {
        return;
      }
      if (msg.t === 'pong') {
        return;
      }
      if (msg.t === 'ipc_result' && typeof msg.id === 'string') {
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        this.pending.delete(msg.id);
        clearTimeout(entry.timer);
        if (msg.ok) {
          entry.resolve(msg.result);
        } else {
          entry.reject(new Error(typeof msg.error === 'string' ? msg.error : 'IPC bridge error'));
        }
        return;
      }
      if (msg.t === 'ipc_push' && typeof msg.channel === 'string') {
        if (
          msg.channel === 'sessionControl.response' &&
          msg.payload &&
          typeof msg.payload === 'object' &&
          typeof (msg.payload as { requestId?: unknown }).requestId === 'string'
        ) {
          this.renewPendingSessionControl((msg.payload as { requestId: string }).requestId);
        }
        this.dispatchPush(msg.channel, msg.payload);
      }
    });

    ws.addEventListener('close', (evt) => {
      if (this.ws === ws) this.ws = null;
      this.clearPingTimer();
      this.dispatchPush('loro.status', false);
      const err = new Error(`Bridge closed (${evt.code}${evt.reason ? `: ${evt.reason}` : ''})`);
      this.rejectAllPending(err);
      this.rejectOpenWaiters(err);

      if (evt.code === 4001) {
        this.handleUnauthorized();
        return;
      }

      // Browsers report HTTP 401/403/404 WebSocket handshake failures (e.g. expired cookie
      // after sleeping/idle tab restore) as close code 1006 with `!opened`. Verify session
      // liveness so the user is sent cleanly to the Login Gate instead of hanging forever.
      if (!this.disposed && !opened) {
        void this.probeSessionOrReconnect();
        return;
      }

      if (!this.disposed) {
        this.scheduleReconnect();
      }
    });

    ws.addEventListener('error', () => {
      // Close event handles cleanup & reconnect
    });
  }

  private handleUnauthorized(): void {
    this.clearTimers();
    this.setState('unauthorized');
    try {
      window.location.replace('/');
    } catch {
      // Ignore in non-browser tests
    }
  }

  private async probeSessionOrReconnect(): Promise<void> {
    if (this.disposed) return;
    if (this.authProbeInFlight || typeof fetch !== 'function') {
      this.scheduleReconnect();
      return;
    }
    this.authProbeInFlight = true;
    try {
      const res = await fetch('/web/v1/auth/sessions', {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
      });
      if (res.status === 401 || res.status === 403 || res.status === 404) {
        this.handleUnauthorized();
        return;
      }
    } catch {
      // Network error / server restarting -> fall through to reconnect backoff
    } finally {
      this.authProbeInFlight = false;
    }
    if (!this.disposed) {
      this.scheduleReconnect();
    }
  }

  private scheduleReconnect(): void {
    if (this.disposed || this.reconnectTimer) return;
    this.reconnectAttempts += 1;
    const delay = Math.min(500 * Math.pow(1.6, Math.min(this.reconnectAttempts, 8)), MAX_RECONNECT_DELAY_MS);
    this.setState('reconnecting');
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, delay);
  }

  private sendPing(): void {
    const ws = this.ws;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    this.rawSend({ t: 'ping', id: String(Date.now()) });
    if (!this.pongTimer) {
      this.pongTimer = setTimeout(() => {
        this.pongTimer = null;
        if (this.ws === ws && ws.readyState === WebSocket.OPEN) {
          try {
            ws.close(4000, 'ping_timeout');
          } catch {
            // Ignore close errors on dead sockets
          }
        }
      }, PONG_TIMEOUT_MS);
    }
  }

  private clearPongTimer(): void {
    if (this.pongTimer) {
      clearTimeout(this.pongTimer);
      this.pongTimer = null;
    }
  }

  private clearPingTimer(): void {
    this.clearPongTimer();
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
  }

  private clearTimers(): void {
    this.clearPingTimer();
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private resolveOpenWaiters(): void {
    const list = this.openWaiters.splice(0);
    for (const w of list) w.resolve();
  }

  private rejectOpenWaiters(err: Error): void {
    const list = this.openWaiters.splice(0);
    for (const w of list) w.reject(err);
  }

  private rejectAllPending(err: Error): void {
    for (const [id, entry] of this.pending) {
      clearTimeout(entry.timer);
      entry.reject(err);
      this.pending.delete(id);
    }
  }

  private renewPendingSessionControl(sessionControlRequestId: string): void {
    for (const [id, entry] of this.pending) {
      if (entry.sessionControlRequestId !== sessionControlRequestId) continue;
      clearTimeout(entry.timer);
      entry.timer = setTimeout(() => {
        this.pending.delete(id);
        entry.reject(new Error(`LodyNest Web IPC timeout on ${entry.channel}`));
      }, entry.timeoutMs);
    }
  }

  private dispatchPush(channel: string, payload: unknown): void {
    const set = this.pushListeners.get(channel);
    if (!set) return;
    for (const listener of [...set]) {
      try {
        listener(payload);
      } catch {
        // Isolate subscriber errors
      }
    }
  }

  private rawSend(obj: unknown): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(obj));
    }
  }

  async waitUntilOpen(timeoutMs = 10_000): Promise<void> {
    if (this.ws?.readyState === WebSocket.OPEN) return;
    this.start();
    return await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.openWaiters.findIndex((w) => w.resolve === onResolve);
        if (idx >= 0) this.openWaiters.splice(idx, 1);
        reject(new Error('Timed out connecting to LodyNest Web bridge'));
      }, timeoutMs);
      const onResolve = () => {
        clearTimeout(timer);
        resolve();
      };
      const onReject = (err: Error) => {
        clearTimeout(timer);
        reject(err);
      };
      this.openWaiters.push({ resolve: onResolve, reject: onReject });
    });
  }

  async invoke<T = unknown>(
    channel: string,
    args: unknown[] = [],
    timeoutMs = DEFAULT_INVOKE_TIMEOUT_MS
  ): Promise<T> {
    await this.waitUntilOpen(Math.min(timeoutMs, 10_000));
    const id =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `req_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;

    const sessionControlRequestId =
      channel === 'sessionControl.send' &&
      args[0] &&
      typeof args[0] === 'object' &&
      typeof (args[0] as { requestId?: unknown }).requestId === 'string'
        ? (args[0] as { requestId: string }).requestId
        : undefined;

    return await new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`LodyNest Web IPC timeout on ${channel}`));
      }, timeoutMs);
      this.pending.set(id, {
        channel,
        timeoutMs,
        ...(sessionControlRequestId ? { sessionControlRequestId } : {}),
        resolve: resolve as (v: unknown) => void,
        reject,
        timer,
      });
      this.rawSend({ t: 'ipc_invoke', id, channel, args });
    });
  }

  send(channel: string, payload: unknown): void {
    const isSubscription = channel === 'loro.subscribe' || channel === 'cli.subscribe';
    if (isSubscription) {
      this.subscribedChannels.set(channel, payload);
    }
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.rawSend({ t: 'ipc_send', channel, payload });
      return;
    }
    this.start();
    // Subscriptions are automatically flushed in the `open` handler with their latest payload.
    if (isSubscription) return;
    void this.waitUntilOpen(10_000)
      .then(() => {
        this.rawSend({ t: 'ipc_send', channel, payload });
      })
      .catch(() => {});
  }

  onPush(channel: string, listener: (payload: unknown) => void): () => void {
    let set = this.pushListeners.get(channel);
    if (!set) {
      set = new Set();
      this.pushListeners.set(channel, set);
    }
    set.add(listener);
    return () => {
      set?.delete(listener);
      if (set && set.size === 0) this.pushListeners.delete(channel);
    };
  }

  dispose(): void {
    this.disposed = true;
    this.unbindLifecycleListeners();
    this.clearTimers();
    this.rejectAllPending(new Error('Web bridge disposed'));
    this.rejectOpenWaiters(new Error('Web bridge disposed'));
    if (this.ws) {
      try {
        this.ws.close(1000, 'client_dispose');
      } catch {
        // Ignore
      }
      this.ws = null;
    }
    this.pushListeners.clear();
    this.stateListeners.clear();
  }
}

let sharedClient: MeshWebBridgeClient | null = null;

export function getMeshWebBridgeClient(): MeshWebBridgeClient {
  if (!sharedClient) {
    sharedClient = new MeshWebBridgeClient();
  }
  return sharedClient;
}
