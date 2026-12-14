import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { test } from 'node:test';
import {
  dialPinnedWebSocket,
  type MinimalWebSocket,
} from '../../mesh-transport/src/index.ts';
import {
  generatePrivateRootCa,
  generateServerLeafCert,
} from '../../pki/src/index.ts';
import {
  encodeLogicalMeshWorkspaceId,
  LodyNestMeshNode,
  MeshSqliteStore,
  UpstreamLocalCliIpcAdapter,
  WEB_CSRF_HEADER_NAME,
  WEB_SESSION_COOKIE_NAME,
  type LocalCliHostAdapter,
  type LocalSessionMessage,
  type LocalSessionSummary,
  type LocalWorkspaceDescriptor,
} from '../src/index.ts';

// --- Minimal CBOR Encoder (supports integer keys for COSE & WebAuthn test fixtures) ---

function encodeCborHeader(major: number, len: number): Buffer {
  const prefix = major << 5;
  if (len < 24) return Buffer.from([prefix | len]);
  if (len < 0x100) return Buffer.from([prefix | 24, len]);
  if (len < 0x10000) {
    const b = Buffer.alloc(3);
    b[0] = prefix | 25;
    b.writeUInt16BE(len, 1);
    return b;
  }
  const b = Buffer.alloc(5);
  b[0] = prefix | 26;
  b.writeUInt32BE(len, 1);
  return b;
}

function encodeCborValue(val: unknown): Buffer {
  if (typeof val === 'number') {
    if (val >= 0) return encodeCborHeader(0, val);
    return encodeCborHeader(1, -1 - val);
  }
  if (typeof val === 'string') {
    const utf8 = Buffer.from(val, 'utf8');
    return Buffer.concat([encodeCborHeader(3, utf8.length), utf8]);
  }
  if (val instanceof Uint8Array || Buffer.isBuffer(val)) {
    const buf = Buffer.from(val);
    return Buffer.concat([encodeCborHeader(2, buf.length), buf]);
  }
  if (val instanceof Map) {
    const parts: Buffer[] = [encodeCborHeader(5, val.size)];
    for (const [k, v] of val.entries()) {
      parts.push(encodeCborValue(k), encodeCborValue(v));
    }
    return Buffer.concat(parts);
  }
  if (val && typeof val === 'object') {
    const entries = Object.entries(val as Record<string, unknown>);
    const parts: Buffer[] = [encodeCborHeader(5, entries.length)];
    for (const [k, v] of entries) {
      parts.push(encodeCborValue(k), encodeCborValue(v));
    }
    return Buffer.concat(parts);
  }
  throw new Error(`Unsupported test CBOR type: ${typeof val}`);
}

function toB64Url(buf: Uint8Array | Buffer): string {
  return Buffer.from(buf).toString('base64url');
}

function sha256(buf: Uint8Array | Buffer | string): Buffer {
  return crypto.createHash('sha256').update(buf).digest();
}

interface FakeAuthenticator {
  alg: -7 | -8 | -257;
  credentialId: Buffer;
  cosePublicKey: Buffer;
  privateKey: crypto.KeyObject;
  signCount: number;
  backedUp: boolean;
}

function createFakeAuthenticator(alg: -7 | -8 | -257, backedUp = true): FakeAuthenticator {
  const credentialId = crypto.randomBytes(32);
  if (alg === -7) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
    const coseMap = new Map<number, unknown>([
      [1, 2], // kty: EC2
      [3, -7], // alg: ES256
      [-1, 1], // crv: P-256
      [-2, Buffer.from(jwk.x, 'base64url')],
      [-3, Buffer.from(jwk.y, 'base64url')],
    ]);
    return { alg, credentialId, cosePublicKey: encodeCborValue(coseMap), privateKey, signCount: 0, backedUp };
  }
  if (alg === -8) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const jwk = publicKey.export({ format: 'jwk' }) as { x: string };
    const coseMap = new Map<number, unknown>([
      [1, 1], // kty: OKP
      [3, -8], // alg: EdDSA
      [-1, 6], // crv: Ed25519
      [-2, Buffer.from(jwk.x, 'base64url')],
    ]);
    return { alg, credentialId, cosePublicKey: encodeCborValue(coseMap), privateKey, signCount: 0, backedUp };
  }
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' }) as { n: string; e: string };
  const coseMap = new Map<number, unknown>([
    [1, 3], // kty: RSA
    [3, -257], // alg: RS256
    [-1, Buffer.from(jwk.n, 'base64url')],
    [-2, Buffer.from(jwk.e, 'base64url')],
  ]);
  return { alg, credentialId, cosePublicKey: encodeCborValue(coseMap), privateKey, signCount: 0, backedUp };
}

function buildRegistrationResponse(input: {
  auth: FakeAuthenticator;
  rpId: string;
  origin: string;
  challenge: string;
  uv?: boolean;
}) {
  const clientDataJSON = Buffer.from(
    JSON.stringify({
      type: 'webauthn.create',
      challenge: input.challenge,
      origin: input.origin,
      crossOrigin: false,
    }),
    'utf8'
  );
  const rpIdHash = sha256(input.rpId);
  let flags = 0x01 | 0x40; // UP | AT
  if (input.uv !== false) flags |= 0x04; // UV
  if (input.auth.backedUp) flags |= 0x08 | 0x10; // BE | BS
  const signCountBuf = Buffer.alloc(4);
  signCountBuf.writeUInt32BE(input.auth.signCount, 0);
  const aaguid = Buffer.alloc(16, 0);
  const credLenBuf = Buffer.alloc(2);
  credLenBuf.writeUInt16BE(input.auth.credentialId.length, 0);
  const authData = Buffer.concat([
    rpIdHash,
    Buffer.from([flags]),
    signCountBuf,
    aaguid,
    credLenBuf,
    input.auth.credentialId,
    input.auth.cosePublicKey,
  ]);
  const attestationObject = encodeCborValue(
    new Map<string, unknown>([
      ['fmt', 'none'],
      ['attStmt', new Map()],
      ['authData', authData],
    ])
  );
  return {
    clientDataJSON: toB64Url(clientDataJSON),
    attestationObject: toB64Url(attestationObject),
  };
}

function buildAssertionResponse(input: {
  auth: FakeAuthenticator;
  rpId: string;
  origin: string;
  challenge: string;
  uv?: boolean;
  signCountOverride?: number;
}) {
  const clientDataJSON = Buffer.from(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: input.challenge,
      origin: input.origin,
      crossOrigin: false,
    }),
    'utf8'
  );
  const rpIdHash = sha256(input.rpId);
  let flags = 0x01; // UP
  if (input.uv !== false) flags |= 0x04; // UV
  if (input.auth.backedUp) flags |= 0x08 | 0x10;
  const sc = input.signCountOverride ?? input.auth.signCount;
  const signCountBuf = Buffer.alloc(4);
  signCountBuf.writeUInt32BE(sc, 0);
  const authData = Buffer.concat([rpIdHash, Buffer.from([flags]), signCountBuf]);
  const signedPayload = Buffer.concat([authData, sha256(clientDataJSON)]);
  const signature = crypto.sign(
    input.auth.alg === -8 ? null : 'sha256',
    signedPayload,
    input.auth.privateKey
  );
  return {
    credentialId: toB64Url(input.auth.credentialId),
    clientDataJSON: toB64Url(clientDataJSON),
    authenticatorData: toB64Url(authData),
    signature: toB64Url(signature),
  };
}

// --- Raw HTTPS Request Helper ---

async function httpsReq(input: {
  port: number;
  method?: string;
  pathname: string;
  headers?: Record<string, string>;
  body?: unknown;
  caCertPem?: string;
}): Promise<{ status: number; headers: http.IncomingHttpHeaders; text: string; json: Record<string, unknown> }> {
  const payload = input.body !== undefined ? JSON.stringify(input.body) : undefined;
  return await new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: '127.0.0.1',
        port: input.port,
        path: input.pathname,
        method: input.method ?? (payload !== undefined ? 'POST' : 'GET'),
        headers: {
          ...(payload !== undefined
            ? { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(payload)) }
            : {}),
          ...input.headers,
        },
        agent: false,
        ca: input.caCertPem,
        rejectUnauthorized: false,
        minVersion: 'TLSv1.2',
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json: Record<string, unknown> = {};
          try {
            json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
          } catch {
            // Non-JSON response
          }
          resolve({ status: res.statusCode ?? 0, headers: res.headers, text, json });
        });
      }
    );
    req.on('error', reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

function extractCookiePair(setCookie: string | string[] | undefined): string {
  const list = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  for (const item of list) {
    if (item.startsWith(`${WEB_SESSION_COOKIE_NAME}=`)) {
      return item.split(';')[0]!;
    }
  }
  return '';
}

function createFakeCliAdapter(input: {
  machineId: string;
  workspaces: LocalWorkspaceDescriptor[];
  sessionsByWs: Record<string, LocalSessionSummary[]>;
}): LocalCliHostAdapter {
  const history = new Map<string, LocalSessionMessage[]>();
  return {
    getHostInfo: async () => ({
      machineId: input.machineId,
      cliOnline: true,
      workspaces: input.workspaces,
    }),
    listSessions: async (wsId) => input.sessionsByWs[wsId] ?? [],
    readSessionHistory: async (wsId, sessId) => history.get(`${wsId}:${sessId}`) ?? [],
    sendSessionChat: async ({ workspaceId, sessionId, userTurnId, text, requesterAccountId }) => {
      const list = history.get(`${workspaceId}:${sessionId}`) ?? [];
      list.push({ turnId: userTurnId, role: 'user', text, createdAt: Date.now(), requesterAccountId });
      history.set(`${workspaceId}:${sessionId}`, list);
      return { accepted: true, userTurnId, sessionId };
    },
    cancelSession: async () => ({ cancelled: true }),
    sendRawSessionControl: async (req, onResponse) => {
      const resp = {
        type: 'session/ack',
        ok: true,
        workspaceId: req.workspaceId,
        sessionId: req.sessionId,
        echoType: req.type,
        requireOwnerToolApproval: req.requireOwnerToolApproval === true,
      };
      onResponse?.(resp);
      return { ok: true, response: resp };
    },
    sendRawMachineRpc: async (req) => ({
      ok: true,
      result: {
        echoedMethod: req.method,
        workspaceId: req.workspaceId,
        sessionId: req.sessionId ?? (req.params as Record<string, unknown> | undefined)?.sessionId,
        machineId: input.machineId,
        requireOwnerToolApproval:
          req.requireOwnerToolApproval === true ||
          (req.params as Record<string, unknown> | undefined)?.requireOwnerToolApproval === true,
      },
    }),
    sendRawLocalProjectControl: async (req) => ({
      ok: true,
      type: req.type,
      workspaceId: req.workspaceId,
    }),
  };
}

/** Spins up a real Unix-socket mock CLI daemon speaking Upstream NDJSON Local Data Plane v7 + HTTP control sockets! */
async function startMockUpstreamUnixCli(input: {
  localDataDir: string;
  machineId: string;
  workspace: LocalWorkspaceDescriptor;
  sessions: LocalSessionSummary[];
}): Promise<{
  close: () => Promise<void>;
  receivedDataPlaneFrames: Array<Record<string, unknown>>;
}> {
  const runDir = path.join(input.localDataDir, 'run');
  fs.mkdirSync(runDir, { recursive: true });
  const token = crypto.randomBytes(16).toString('hex');
  const sockBase = path.join(os.tmpdir(), `lody-mock-cli-${crypto.randomBytes(4).toString('hex')}`);
  const probeSocketPath = `${sockBase}-probe.sock`;
  const controlSocketPath = `${sockBase}-ctrl.sock`;
  const dataPlaneSocketPath = `${sockBase}-dp.sock`;

  const receivedDataPlaneFrames: Array<Record<string, unknown>> = [];

  // 1. Probe HTTP Unix socket (/healthz and /state)
  const probeSrv = http.createServer((req, res) => {
    if (req.url === '/healthz') {
      const body = JSON.stringify({ ok: true, machineId: input.machineId });
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
      res.end(body);
      return;
    }
    if (req.url === '/state') {
      const body = JSON.stringify({
        ok: true,
        machineId: input.machineId,
        workspaces: [
          {
            id: input.workspace.workspaceId,
            workspaceId: input.workspace.workspaceId,
            name: input.workspace.name,
            slug: input.workspace.slug,
          },
        ],
      });
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
      res.end(body);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  // 2. Control HTTP Unix socket (/session-control, /machine-rpc, /local-project-control)
  const ctrlSrv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<string, unknown>;
      if (req.url === '/session-control') {
        const line = JSON.stringify({
          type: 'session/status_response',
          ok: true,
          workspaceId: body.workspaceId,
          machineId: input.machineId,
          handledBy: 'mock-unix-control',
        });
        res.writeHead(200, { 'Content-Type': 'application/x-ndjson' });
        res.end(`${line}\n`);
        return;
      }
      if (req.url === '/machine-rpc') {
        if (body.method === 'session/list') {
          const resp = JSON.stringify({ ok: true, result: { sessions: input.sessions } });
          res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(resp) });
          res.end(resp);
          return;
        }
        const resp = JSON.stringify({
          ok: true,
          result: {
            handledBy: 'mock-unix-machine-rpc',
            method: body.method,
            workspaceId: body.workspaceId,
            machineId: input.machineId,
          },
        });
        res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(resp) });
        res.end(resp);
        return;
      }
      if (req.url === '/local-project-control') {
        const resp = JSON.stringify({ ok: true, handledBy: 'mock-unix-project', type: body.type });
        res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(resp) });
        res.end(resp);
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  // 3. Local Data Plane v7 NDJSON Unix socket
  const dpSockets = new Set<net.Socket>();
  const dpSrv = net.createServer((sock) => {
    dpSockets.add(sock);
    sock.once('close', () => dpSockets.delete(sock));
    let authed = false;
    let buf = '';
    sock.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      let idx: number;
      while ((idx = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        const msg = JSON.parse(line) as Record<string, unknown>;
        if (!authed) {
          if (msg.type === 'authenticate' && msg.token === token) {
            authed = true;
            sock.write(`${JSON.stringify({ type: 'authenticated' })}\n`);
          } else {
            sock.destroy();
          }
          continue;
        }
        if (msg.type === 'ping') {
          sock.write(`${JSON.stringify({ protocolVersion: 7, type: 'pong' })}\n`);
          continue;
        }
        receivedDataPlaneFrames.push(msg);
        if (msg.type === 'join') {
          sock.write(
            `${JSON.stringify({
              protocolVersion: 7,
              type: 'joined',
              workspaceId: msg.workspaceId,
              peerId: msg.peerId,
              room: msg.room,
              snapshotBase64: Buffer.from('live-crdt-snapshot').toString('base64'),
            })}\n`
          );
        }
      }
    });
  });

  await Promise.all([
    new Promise<void>((r) => probeSrv.listen(probeSocketPath, r)),
    new Promise<void>((r) => ctrlSrv.listen(controlSocketPath, r)),
    new Promise<void>((r) => dpSrv.listen(dataPlaneSocketPath, r)),
  ]);

  // Write upstream-compatible run/daemon.json + local workspace catalog
  fs.writeFileSync(
    path.join(runDir, 'daemon.json'),
    JSON.stringify({
      pid: process.pid,
      socketPath: probeSocketPath,
      controlSocketPath,
      dataPlaneSocketPath,
      token,
      version: '0.99.0-test',
    })
  );
  const wsDir = path.join(input.localDataDir, 'workspaces', input.workspace.workspaceId);
  fs.mkdirSync(wsDir, { recursive: true });
  fs.writeFileSync(
    path.join(input.localDataDir, 'local-workspaces.json'),
    JSON.stringify({
      workspaces: [{ id: input.workspace.workspaceId, name: input.workspace.name, slug: input.workspace.slug }],
    })
  );
  fs.writeFileSync(
    path.join(wsDir, 'sessions.json'),
    JSON.stringify({ sessions: input.sessions })
  );

  return {
    receivedDataPlaneFrames,
    close: async () => {
      for (const s of dpSockets) s.destroy();
      await Promise.all([
        new Promise<void>((r) => probeSrv.close(() => r())),
        new Promise<void>((r) => ctrlSrv.close(() => r())),
        new Promise<void>((r) => dpSrv.close(() => r())),
      ]);
      for (const p of [probeSocketPath, controlSocketPath, dataPlaneSocketPath]) {
        try {
          fs.unlinkSync(p);
        } catch {
          // Ignore
        }
      }
    },
  };
}

// --- WebSocket JSON RPC helper for `/web/v1/bridge` ---

async function openWebBridgeWs(input: {
  port: number;
  cookie?: string;
  origin?: string;
  hostHeader?: string;
}): Promise<MinimalWebSocket> {
  const hostHeader = input.hostHeader ?? `127.0.0.1:${input.port}`;
  const origin = input.origin ?? `https://${hostHeader}`;
  return await dialPinnedWebSocket({
    url: `wss://127.0.0.1:${input.port}/web/v1/bridge`,
    headers: {
      Origin: origin,
      ...(input.cookie ? { Cookie: input.cookie } : {}),
    },
    allowSelfSignedPeer: true,
    timeoutMs: 5_000,
  });
}

function createBridgeRpcHelper(ws: MinimalWebSocket) {
  const pending = new Map<string, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  const pushes: Array<{ channel: string; payload: unknown }> = [];
  const pushWaiters: Array<(p: { channel: string; payload: unknown }) => void> = [];

  ws.on('message', (data) => {
    if (typeof data !== 'string') return;
    const msg = JSON.parse(data) as Record<string, unknown>;
    if (msg.t === 'ipc_result' && typeof msg.id === 'string') {
      const p = pending.get(msg.id);
      if (!p) return;
      pending.delete(msg.id);
      if (msg.ok) p.resolve(msg.result);
      else p.reject(new Error(String(msg.error ?? 'ipc_error')));
      return;
    }
    if (msg.t === 'ipc_push' && typeof msg.channel === 'string') {
      const item = { channel: msg.channel, payload: msg.payload };
      pushes.push(item);
      for (const w of [...pushWaiters]) w(item);
    }
  });

  return {
    pushes,
    invoke: <T = unknown>(channel: string, args: unknown[] = []): Promise<T> => {
      const id = crypto.randomUUID();
      return new Promise<T>((resolve, reject) => {
        pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
        ws.sendText(JSON.stringify({ t: 'ipc_invoke', id, channel, args }));
      });
    },
    send: (channel: string, payload: unknown) => {
      ws.sendText(JSON.stringify({ t: 'ipc_send', channel, payload }));
    },
    waitForPush: (predicate: (p: { channel: string; payload: unknown }) => boolean, timeoutMs = 5_000) => {
      const existing = pushes.find(predicate);
      if (existing) return Promise.resolve(existing);
      return new Promise<{ channel: string; payload: unknown }>((resolve, reject) => {
        const timer = setTimeout(() => {
          const idx = pushWaiters.indexOf(onItem);
          if (idx >= 0) pushWaiters.splice(idx, 1);
          reject(new Error('Timed out waiting for bridge push'));
        }, timeoutMs);
        const onItem = (item: { channel: string; payload: unknown }) => {
          if (predicate(item)) {
            clearTimeout(timer);
            const idx = pushWaiters.indexOf(onItem);
            if (idx >= 0) pushWaiters.splice(idx, 1);
            resolve(item);
          }
        };
        pushWaiters.push(onItem);
      });
    },
  };
}

// =============================================================================
// TESTS T1 - T6: Default-Closed Gate, Unauth Isolation, Password, WebAuthn
// Passkeys (ES256/EdDSA/RS256), passkey-only Lockout Prevention, IP-Literal
// Guard, CSRF/Origin Guard, and Live WSS Session Revocation
// =============================================================================

test('T1/T2/T3/T5/T6: Default-closed gate, two-stage Login Gate, Argon2id password auth, rate limiting, IP-literal rpId, CSRF/Origin, and instant WSS revocation', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-web-t1-'));
  const webDistDir = path.join(tmpDir, 'fake-web-mesh-dist');
  fs.mkdirSync(path.join(webDistDir, 'assets'), { recursive: true });
  fs.writeFileSync(path.join(webDistDir, 'index.html'), '<!doctype html><title>AUTHENTICATED_SPA_MARKER</title>');
  fs.writeFileSync(path.join(webDistDir, 'assets/app.js'), 'console.log("SPA_ASSET_OK");');

  let wallMs = Date.now();
  const node = new LodyNestMeshNode({
    dataDir: path.join(tmpDir, 'node-a'),
    localHostAdapter: createFakeCliAdapter({
      machineId: 'mach-a',
      workspaces: [{ workspaceId: 'lw_a', name: 'Workspace A', slug: 'ws-a' }],
      sessionsByWs: { lw_a: [{ workspaceId: 'lw_a', sessionId: 's1', title: 'S1', status: 'idle', updatedAt: wallMs }] },
    }),
    webDistDir,
    getClock: () => ({ wallMs, monotonicMs: wallMs }),
  });

  try {
    const snap = await node.createNetwork({ mode: 'personal', port: 0, listenHost: '127.0.0.1' });
    const port = snap.listenPort!;
    assert.equal(snap.webEnabled, false);

    // T1: Default-closed — ALL Web & Bootstrap routes return 404
    assert.equal((await httpsReq({ port, method: 'GET', pathname: '/' })).status, 404);
    assert.equal((await httpsReq({ port, method: 'GET', pathname: '/bootstrap' })).status, 404);
    assert.equal((await httpsReq({ port, method: 'GET', pathname: '/web/v1/auth/status' })).status, 404);
    assert.equal(
      (
        await httpsReq({
          port,
          method: 'POST',
          pathname: '/web/v1/auth/login/password',
          headers: { Origin: `https://127.0.0.1:${port}`, [WEB_CSRF_HEADER_NAME]: '1' },
          body: { password: 'whatever-password' },
        })
      ).status,
      404
    );
    await assert.rejects(() => openWebBridgeWs({ port }), /404/);

    // T3: Weak / empty password refused
    await assert.rejects(() => node.enableWeb({ password: '' }), /at least 8/);
    await assert.rejects(() => node.enableWeb({ password: 'short' }), /at least 8/);

    // T5: IP literal rejected as Passkey RP ID
    assert.throws(() => node.setWebPasskeyRpConfig({ rpId: '192.168.1.50' }), /IP address|valid/i);
    assert.throws(() => node.setWebPasskeyRpConfig({ rpId: '::1' }), /IP address|valid/i);

    // Enable Web with independent Argon2id password
    const enabled = await node.enableWeb({ password: 'CorrectHorseBattery99!' });
    assert.equal(enabled.web.enabled, true);
    assert.equal(enabled.web.authMode, 'password');

    // T2: Unauthenticated Login Gate & zero SPA leakage
    const loginPage = await httpsReq({ port, method: 'GET', pathname: '/' });
    assert.equal(loginPage.status, 200);
    assert.ok(loginPage.text.includes('LodyNest Web'));
    assert.ok(!loginPage.text.includes('AUTHENTICATED_SPA_MARKER'));
    assert.ok(String(loginPage.headers['content-security-policy'] ?? '').includes("default-src 'self'"));

    assert.equal((await httpsReq({ port, method: 'GET', pathname: '/assets/app.js' })).status, 401);
    assert.equal((await httpsReq({ port, method: 'GET', pathname: '/web/v1/resource/dev/tok' })).status, 401);
    await assert.rejects(() => openWebBridgeWs({ port }), /401/);

    // /bootstrap CA trust page & certificates available over HTTPS
    const bootPage = await httpsReq({ port, method: 'GET', pathname: '/bootstrap' });
    assert.equal(bootPage.status, 200);
    const caCrt = await httpsReq({ port, method: 'GET', pathname: '/bootstrap/ca.crt' });
    assert.equal(caCrt.status, 200);
    assert.ok(caCrt.text.includes('BEGIN CERTIFICATE'));
    const mobileCfg = await httpsReq({ port, method: 'GET', pathname: '/bootstrap/lodynest.mobileconfig' });
    assert.equal(mobileCfg.status, 200);
    assert.ok(mobileCfg.text.includes('PayloadContent'));

    // T5: IP-literal request host cleanly reports passkeySupportedOnHost=false
    const statusIp = await httpsReq({
      port,
      method: 'GET',
      pathname: '/web/v1/auth/status',
      headers: { Host: `127.0.0.1:${port}` },
    });
    assert.equal(statusIp.status, 200);
    assert.equal(statusIp.json.requestHostIsIp, true);
    assert.equal(statusIp.json.passkeySupportedOnHost, false);

    // T6: Forged Origin / Missing CSRF header rejected (403)
    const badOrigin = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/login/password',
      headers: { Host: `127.0.0.1:${port}`, Origin: 'https://evil.example', [WEB_CSRF_HEADER_NAME]: '1' },
      body: { password: 'CorrectHorseBattery99!' },
    });
    assert.equal(badOrigin.status, 403);

    const noCsrf = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/login/password',
      headers: { Host: `127.0.0.1:${port}`, Origin: `https://127.0.0.1:${port}` },
      body: { password: 'CorrectHorseBattery99!' },
    });
    assert.equal(noCsrf.status, 403);

    // T3: 8 wrong passwords trigger 429 + Retry-After
    for (let i = 0; i < 8; i++) {
      const fail = await httpsReq({
        port,
        method: 'POST',
        pathname: '/web/v1/auth/login/password',
        headers: { Host: `127.0.0.1:${port}`, Origin: `https://127.0.0.1:${port}`, [WEB_CSRF_HEADER_NAME]: '1' },
        body: { password: `wrong-pw-${i}` },
      });
      assert.equal(fail.status, 401);
    }
    const locked = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/login/password',
      headers: { Host: `127.0.0.1:${port}`, Origin: `https://127.0.0.1:${port}`, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { password: 'CorrectHorseBattery99!' },
    });
    assert.equal(locked.status, 429);
    assert.ok(Number(locked.headers['retry-after']) > 0);

    // Advance clock past lockout window and log in cleanly
    wallMs += 6 * 60 * 1000;
    const okLogin = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/login/password',
      headers: { Host: `127.0.0.1:${port}`, Origin: `https://127.0.0.1:${port}`, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { password: 'CorrectHorseBattery99!' },
    });
    assert.equal(okLogin.status, 200);
    const setCookieHeader = String(okLogin.headers['set-cookie']?.[0] ?? okLogin.headers['set-cookie'] ?? '');
    assert.ok(setCookieHeader.includes(`${WEB_SESSION_COOKIE_NAME}=`));
    assert.ok(setCookieHeader.includes('HttpOnly'));
    assert.ok(setCookieHeader.includes('Secure'));
    assert.ok(setCookieHeader.includes('SameSite=Strict'));
    const cookie = extractCookiePair(okLogin.headers['set-cookie']);

    // Authenticated GET / serves real SPA + static assets return 200
    const spaResp = await httpsReq({ port, method: 'GET', pathname: '/', headers: { Cookie: cookie } });
    assert.equal(spaResp.status, 200);
    assert.ok(spaResp.text.includes('AUTHENTICATED_SPA_MARKER'));
    const assetResp = await httpsReq({ port, method: 'GET', pathname: '/assets/app.js', headers: { Cookie: cookie } });
    assert.equal(assetResp.status, 200);
    assert.ok(assetResp.text.includes('SPA_ASSET_OK'));

    // T6: Forged Origin on WSS upgrade returns 403 even with valid cookie
    await assert.rejects(
      () => openWebBridgeWs({ port, cookie, origin: 'https://evil.example' }),
      /403/
    );

    // Valid WSS connects cleanly, then revoking the session closes it with code 4001 immediately!
    const ws = await openWebBridgeWs({ port, cookie });
    const closePromise = new Promise<{ code: number; reason: string }>((resolve) => {
      ws.once('close', (code, reason) => resolve({ code, reason }));
    });
    const sessionId = String(okLogin.json.sessionId);
    node.revokeWebSession(sessionId);
    const closed = await closePromise;
    assert.equal(closed.code, 4001);

    // Disabling Web reverts `/` to 404 immediately
    node.disableWeb();
    assert.equal((await httpsReq({ port, method: 'GET', pathname: '/', headers: { Cookie: cookie } })).status, 404);
  } finally {
    await node.stop();
    node.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('T4: Full WebAuthn Passkey lifecycle (ES256, EdDSA, RS256), UV/origin/rpId/replay/signCount checks, passwordless passkey-only bootstrap, and lockout prevention', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-web-t4-'));
  let wallMs = Date.now();
  const node = new LodyNestMeshNode({
    dataDir: path.join(tmpDir, 'node-pk'),
    localHostAdapter: createFakeCliAdapter({
      machineId: 'mach-pk',
      workspaces: [{ workspaceId: 'lw_pk', name: 'PK WS', slug: 'pk-ws' }],
      sessionsByWs: {},
    }),
    getClock: () => ({ wallMs, monotonicMs: wallMs }),
  });

  try {
    const snap = await node.createNetwork({ mode: 'personal', port: 0, listenHost: '127.0.0.1' });
    const port = snap.listenPort!;
    const rpId = 'mesh-host.local';
    const hostHeader = `${rpId}:${port}`;
    const origin = `https://${hostHeader}`;

    // Cannot switch to passkey-only before any verified Passkey exists
    assert.throws(() => node.setWebAuthMode('passkey-only'), /Register and verify at least one Passkey/i);

    // Passwordless initial bootstrap into passkey-only mode via 5-min one-time enroll link!
    const boot = await node.enableWeb({ passkeyOnly: true, rpId });
    assert.ok(boot.enrollUrl);
    const enrollToken = decodeURIComponent(boot.enrollUrl!.split('#enroll=')[1]!);
    assert.equal(boot.web.authMode, 'passkey-only');
    assert.equal(boot.web.hasPassword, false);

    // Password login is strictly blocked (403) in passkey-only mode
    const pwAttempt = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/login/password',
      headers: { Host: hostHeader, Origin: origin, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { password: 'AnyPassword123!' },
    });
    assert.equal(pwAttempt.status, 403);

    // 1. Register ES256 (P-256) Passkey using the one-time enroll token
    const es256Auth = createFakeAuthenticator(-7, true);
    const regOptRes = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/enroll/options',
      headers: { Host: hostHeader, Origin: origin, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { enrollToken, label: 'MacBook Touch ID (ES256)' },
    });
    assert.equal(regOptRes.status, 200);
    const regChallenge = String(regOptRes.json.challenge);

    // Reject UV=0 registration
    const badUvReg = buildRegistrationResponse({ auth: es256Auth, rpId, origin, challenge: regChallenge, uv: false });
    const badUvRes = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/enroll/verify',
      headers: { Host: hostHeader, Origin: origin, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { challenge: regChallenge, ...badUvReg },
    });
    assert.equal(badUvRes.status, 401);

    // Challenge is single-use: re-request fresh challenge and succeed with UV=1
    const regOpt2 = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/enroll/options',
      headers: { Host: hostHeader, Origin: origin, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { enrollToken, label: 'MacBook Touch ID (ES256)' },
    });
    assert.equal(regOpt2.status, 200);
    const regChallenge2 = String(regOpt2.json.challenge);
    const validReg = buildRegistrationResponse({ auth: es256Auth, rpId, origin, challenge: regChallenge2, uv: true });
    const regDone = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/enroll/verify',
      headers: { Host: hostHeader, Origin: origin, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { challenge: regChallenge2, ...validReg, transports: ['internal', 'hybrid'] },
    });
    assert.equal(regDone.status, 200);
    assert.equal(regDone.json.requiresAssertionVerification, true);
    const verifyOpts = regDone.json.verifyAssertionOptions as { challenge: string };

    // Complete mandatory post-enrollment assertion verification (synced passkey signCount 0 -> 0 passes!)
    const verifyAssert = buildAssertionResponse({
      auth: es256Auth,
      rpId,
      origin,
      challenge: verifyOpts.challenge,
    });
    const verifyDone = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/login/verify',
      headers: { Host: hostHeader, Origin: origin, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { challenge: verifyOpts.challenge, ...verifyAssert },
    });
    assert.equal(verifyDone.status, 200);
    const sessionCookie = extractCookiePair(verifyDone.headers['set-cookie']);
    assert.ok(sessionCookie.startsWith(`${WEB_SESSION_COOKIE_NAME}=`));

    // Verify passkey is marked verifiedAssertion=true, strictly 1 active session was minted (no orphan enrollment session),
    // and cannot be revoked because it's the last verified passkey in passkey-only mode!
    const adminSnap1 = node.getWebAdminSnapshot();
    assert.equal(adminSnap1.passkeys.length, 1);
    assert.equal(adminSnap1.passkeys[0]!.verifiedAssertion, true);
    assert.equal(adminSnap1.activeSessions.length, 1);
    assert.throws(() => node.revokeWebPasskey(adminSnap1.passkeys[0]!.credentialId), /last verified Passkey/i);

    // Reject obfuscated IPv4 RP IDs (Low #10)
    assert.throws(() => node.setWebPasskeyRpConfig({ rpId: '127.1' }), /RP ID|hostname|IP/i);
    assert.throws(() => node.setWebPasskeyRpConfig({ rpId: '0177.0.0.1' }), /RP ID|hostname|IP/i);

    // Default HTTPS port :443 normalization in same-origin check (Low #10)
    const port443Status = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/login/options',
      headers: { Host: `${rpId}:443`, Origin: `https://${rpId}`, [WEB_CSRF_HEADER_NAME]: '1' },
      body: {},
    });
    assert.equal(port443Status.status, 200);

    // 2. Enroll 2nd Passkey using EdDSA (Ed25519) + hardware signCount (>0) via authenticated session
    const edAuth = createFakeAuthenticator(-8, false);
    edAuth.signCount = 10;
    const edOpt = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/enroll/options',
      headers: { Host: hostHeader, Origin: origin, Cookie: sessionCookie, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { label: 'YubiKey Ed25519' },
    });
    assert.equal(edOpt.status, 200);
    const edReg = buildRegistrationResponse({ auth: edAuth, rpId, origin, challenge: String(edOpt.json.challenge) });
    const edRegDone = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/enroll/verify',
      headers: { Host: hostHeader, Origin: origin, Cookie: sessionCookie, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { challenge: String(edOpt.json.challenge), ...edReg },
    });
    assert.equal(edRegDone.status, 200);

    // Medium #7: While 2nd Passkey is still UNVERIFIED, revoking the 1st VERIFIED Passkey must still be refused!
    assert.throws(() => node.revokeWebPasskey(adminSnap1.passkeys[0]!.credentialId), /last verified Passkey/i);

    // Test signCount rollback (10 -> 10 must be rejected!)
    const rollbackChallenge = (edRegDone.json.verifyAssertionOptions as { challenge: string }).challenge;
    const rollbackAssert = buildAssertionResponse({
      auth: edAuth,
      rpId,
      origin,
      challenge: rollbackChallenge,
      signCountOverride: 10, // Not strictly greater than stored 10!
    });
    const rollbackRes = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/login/verify',
      headers: { Host: hostHeader, Origin: origin, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { challenge: rollbackChallenge, ...rollbackAssert },
    });
    assert.equal(rollbackRes.status, 401);
    assert.equal(rollbackRes.json.error, 'sign_count_rollback');

    // Now test valid Ed25519 Passkey login with incremented signCount (10 -> 11)
    const loginOpt = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/login/options',
      headers: { Host: hostHeader, Origin: origin, [WEB_CSRF_HEADER_NAME]: '1' },
      body: {},
    });
    assert.equal(loginOpt.status, 200);
    edAuth.signCount = 11;
    const validEdAssert = buildAssertionResponse({
      auth: edAuth,
      rpId,
      origin,
      challenge: String(loginOpt.json.challenge),
    });
    const edLoginDone = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/login/verify',
      headers: { Host: hostHeader, Origin: origin, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { challenge: String(loginOpt.json.challenge), ...validEdAssert },
    });
    assert.equal(edLoginDone.status, 200);

    // 3. Enroll & verify 3rd Passkey using RS256 (-257)
    const rsaAuth = createFakeAuthenticator(-257, true);
    const rsaOpt = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/enroll/options',
      headers: { Host: hostHeader, Origin: origin, Cookie: sessionCookie, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { label: 'TPM RS256' },
    });
    const rsaReg = buildRegistrationResponse({ auth: rsaAuth, rpId, origin, challenge: String(rsaOpt.json.challenge) });
    const rsaDone = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/enroll/verify',
      headers: { Host: hostHeader, Origin: origin, Cookie: sessionCookie, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { challenge: String(rsaOpt.json.challenge), ...rsaReg },
    });
    assert.equal(rsaDone.status, 200);
    const rsaChallenge = (rsaDone.json.verifyAssertionOptions as { challenge: string }).challenge;
    const rsaAssert = buildAssertionResponse({ auth: rsaAuth, rpId, origin, challenge: rsaChallenge });
    const rsaLogin = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/login/verify',
      headers: { Host: hostHeader, Origin: origin, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { challenge: rsaChallenge, ...rsaAssert },
    });
    assert.equal(rsaLogin.status, 200);

    // Verify wrong rpIdHash & wrong origin are rejected
    const badOpt = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/login/options',
      headers: { Host: hostHeader, Origin: origin, [WEB_CSRF_HEADER_NAME]: '1' },
      body: {},
    });
    const badOriginAssert = buildAssertionResponse({
      auth: rsaAuth,
      rpId,
      origin: 'https://phishing.example:8787',
      challenge: String(badOpt.json.challenge),
    });
    const badOriginRes = await httpsReq({
      port,
      method: 'POST',
      pathname: '/web/v1/auth/passkey/login/verify',
      headers: { Host: hostHeader, Origin: origin, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { challenge: String(badOpt.json.challenge), ...badOriginAssert },
    });
    assert.equal(badOriginRes.status, 401);
    assert.equal(badOriginRes.json.error, 'origin_mismatch');

    // Local emergency auth reset clears all passkeys, sessions, and resets to password mode disabled
    const afterReset = node.resetWebAuth();
    assert.equal(afterReset.enabled, false);
    assert.equal(afterReset.authMode, 'password');
    assert.equal(afterReset.passkeys.length, 0);
    assert.equal(afterReset.activeSessions.length, 0);
  } finally {
    await node.stop();
    node.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =============================================================================
// TESTS T7 & T9: 2-Node Remote Control E2E over Relay + Real Unix Socket NDJSON
// Data Plane v7 + Session Control + Machine RPC + Fail-Closed Policy Checks
// =============================================================================

test('T7 & T9: Browser -> Node A Web Bridge -> E2EE Relay -> Outbound-only Node B real Unix CLI Data Plane v7 + Session Control + Machine RPC + Fail-closed PTY/Preview', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-web-t7-'));
  const localDirB = path.join(tmpDir, 'cli-b-data');
  const mockCliB = await startMockUpstreamUnixCli({
    localDataDir: localDirB,
    machineId: 'mach-nat-b',
    workspace: { workspaceId: 'lw_b_real', name: 'Office Linux Box', slug: 'office-linux' },
    sessions: [{ workspaceId: 'lw_b_real', sessionId: 'sess_b1', title: 'Remote Build', status: 'idle', updatedAt: Date.now() }],
  });

  const nodeA = new LodyNestMeshNode({
    dataDir: path.join(tmpDir, 'node-a'),
    localHostAdapter: createFakeCliAdapter({
      machineId: 'mach-entry-a',
      workspaces: [{ workspaceId: 'lw_a_real', name: 'Laptop A', slug: 'laptop-a' }],
      sessionsByWs: {},
    }),
  });
  const nodeB = new LodyNestMeshNode({
    dataDir: path.join(tmpDir, 'node-b'),
    localHostAdapter: new UpstreamLocalCliIpcAdapter({ localDataDir: localDirB }),
  });

  let ws: MinimalWebSocket | null = null;
  try {
    const snapA = await nodeA.createNetwork({
      mode: 'personal',
      port: 0,
      listenHost: '127.0.0.1',
      deviceName: 'Entry Laptop A',
    });
    const portA = snapA.listenPort!;

    // Pair outbound-only Node B to Node A (B listens on ZERO inbound ports; communicates strictly via A's WSS E2EE relay!)
    const pairing = await nodeA.startPersonalPairing();
    const pendingB = await nodeB.submitPersonalPairingRequest({
      pairUri: pairing.pairUri,
      deviceName: 'NAT Office Linux B',
      deviceClass: 'headless-host',
    });
    await nodeA.approvePersonalPairingRequest({
      lookupId: pairing.lookupId,
      pairSecret: pairing.pairSecret,
    });
    const snapB = await nodeB.finalizePersonalPairingJoin({ pending: pendingB });
    assert.equal(snapB.listenPort, null); // Confirm Node B is strictly outbound-only!

    // Enable Web on Entry Node A & log in as browser client
    await nodeA.enableWeb({ password: 'SuperSecretWebPass!2026' });
    const loginRes = await httpsReq({
      port: portA,
      method: 'POST',
      pathname: '/web/v1/auth/login/password',
      headers: { Host: `127.0.0.1:${portA}`, Origin: `https://127.0.0.1:${portA}`, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { password: 'SuperSecretWebPass!2026' },
    });
    assert.equal(loginRes.status, 200);
    const cookie = extractCookiePair(loginRes.headers['set-cookie']);

    ws = await openWebBridgeWs({ port: portA, cookie });
    const rpc = createBridgeRpcHelper(ws);

    // 1. Unified multi-device workspace snapshot exposes BOTH A (local) and B (own-remote)!
    const platSnap = await rpc.invoke<{
      workspaces: Array<{ logicalId: string; hostDeviceId: string; originKind: string; machineId: string | null }>;
    }>('localPlatform.getSnapshot');
    const logicalB = encodeLogicalMeshWorkspaceId(snapB.deviceId!, 'lw_b_real');
    assert.ok(platSnap.workspaces.some((w) => w.logicalId === 'lw_a_real' && w.originKind === 'local'));
    const routeB = platSnap.workspaces.find((w) => w.logicalId === logicalB);
    assert.ok(routeB, `Expected remote workspace ${logicalB} in unified snapshot`);
    assert.equal(routeB.machineId, 'mach-nat-b');

    // 2. CLI probe for Node B's workspace resolves B's machineId
    const cliStateB = await rpc.invoke<{ runtime?: { machineId?: string }; localAgentEnabled: boolean }>(
      'cli.getState',
      [{ workspaceId: logicalB }]
    );
    assert.equal(cliStateB.localAgentEnabled, true);
    assert.equal(cliStateB.runtime?.machineId, 'mach-nat-b');

    // 3. Real NDJSON Data Plane v7 round-trip over E2EE Relay: Browser -> A -> Relay -> B -> Unix Socket -> B -> Relay -> A -> Browser!
    rpc.send('loro.subscribe', null);
    rpc.send('loro.send', {
      protocolVersion: 7,
      type: 'join',
      workspaceId: logicalB,
      peerId: 'browser-peer-1',
      room: { scope: 'session', docId: 'sess_b1' },
    });
    const joinedPush = await rpc.waitForPush(
      (p) =>
        p.channel === 'loro.event' &&
        (p.payload as Record<string, unknown>)?.type === 'joined' &&
        (p.payload as Record<string, unknown>)?.workspaceId === logicalB
    );
    assert.equal((joinedPush.payload as Record<string, unknown>).peerId, 'browser-peer-1');
    assert.ok(
      mockCliB.receivedDataPlaneFrames.some(
        (f) => f.type === 'join' && f.workspaceId === 'lw_b_real'
      )
    );

    // 4. Remote `/session-control` streaming & `/machine-rpc` routed cleanly to Node B's Unix control socket
    const scRes = await rpc.invoke<{ ok: boolean }>('sessionControl.send', [
      {
        requestId: 'req-sc-b1',
        message: { type: 'session/status', workspaceId: logicalB, sessionId: 'sess_b1' },
      },
    ]);
    assert.equal(scRes.ok, true);
    const scPush = await rpc.waitForPush(
      (p) =>
        p.channel === 'sessionControl.response' &&
        (p.payload as { requestId?: string })?.requestId === 'req-sc-b1'
    );
    assert.equal(
      ((scPush.payload as { response?: { handledBy?: string } }).response)?.handledBy,
      'mock-unix-control'
    );

    const mrRes = await rpc.invoke<{ ok: boolean; result?: { handledBy?: string; machineId?: string } }>(
      'machineRpc.send',
      [{ workspaceId: logicalB, machineId: 'mach-nat-b', method: 'file/preview', params: { path: 'README.md' } }]
    );
    assert.equal(mrRes.ok, true);
    assert.equal(mrRes.result?.handledBy, 'mock-unix-machine-rpc');
    assert.equal(mrRes.result?.machineId, 'mach-nat-b');

    // 5. T9: Fail-closed enforcement for disabled PTY terminal, remote preview proxy, and Electron OS pickers
    await assert.rejects(() => rpc.invoke('terminal.spawn', [{ workspaceId: logicalB }]), /disabled/i);
    await assert.rejects(() => rpc.invoke('publicBrowser.create', [{ browserId: 'b1' }]), /disabled/i);
    await assert.rejects(() => rpc.invoke('localProjects.selectDirectory', []), /disabled/i);
    await assert.rejects(() => rpc.invoke('app.revealLocalPath', ['/etc/passwd']), /disabled/i);
    await assert.rejects(() => rpc.invoke('app.openInIde', ['/tmp']), /disabled/i);

    const blockedPreview = await rpc.invoke<{ ok: boolean; error?: string }>('machineRpc.send', [
      { workspaceId: logicalB, method: 'session/preview-start', params: {} },
    ]);
    assert.equal(blockedPreview.ok, false);
    assert.equal(blockedPreview.error, 'disabled_in_web');

    const blockedTermRpc = await rpc.invoke<{ ok: boolean; error?: string }>('machineRpc.send', [
      { workspaceId: logicalB, method: 'terminal/open', params: {} },
    ]);
    assert.equal(blockedTermRpc.ok, false);
    assert.equal(blockedTermRpc.error, 'disabled_in_web');
  } finally {
    ws?.close();
    await nodeB.stop();
    nodeB.close();
    await nodeA.stop();
    nodeA.close();
    await mockCliB.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =============================================================================
// TEST T8: Cross-Account Team Mode Zero-Leakage Projected Meta & Revocation
// =============================================================================

test('T8: Team Mode cross-account Web bridge projects ONLY granted sessions (zero ungranted title leaks) and enforces read-only & instant grant revocation', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-web-t8-'));
  let wallMs = Date.now();

  const nodeOwnerA = new LodyNestMeshNode({
    dataDir: path.join(tmpDir, 'team-owner-a'),
    localHostAdapter: createFakeCliAdapter({
      machineId: 'mach-owner-a',
      workspaces: [{ workspaceId: 'lw_owner', name: 'Owner WS', slug: 'owner-ws' }],
      sessionsByWs: {},
    }),
    getClock: () => ({ wallMs, monotonicMs: wallMs }),
  });

  const nodeTeammateC = new LodyNestMeshNode({
    dataDir: path.join(tmpDir, 'team-member-c'),
    localHostAdapter: createFakeCliAdapter({
      machineId: 'mach-teammate-c',
      workspaces: [{ workspaceId: 'lw_team_c', name: 'Teammate C WS', slug: 'team-c' }],
      sessionsByWs: {
        lw_team_c: [
          { workspaceId: 'lw_team_c', sessionId: 'sess_shared_1', title: 'Shared Sprint Task', status: 'idle', updatedAt: wallMs },
          { workspaceId: 'lw_team_c', sessionId: 'sess_secret_2', title: 'Top Secret Roadmap', status: 'idle', updatedAt: wallMs },
        ],
      },
    }),
    getClock: () => ({ wallMs, monotonicMs: wallMs }),
  });

  let ws: MinimalWebSocket | null = null;
  try {
    const snapA = await nodeOwnerA.createNetwork({
      mode: 'team',
      port: 0,
      listenHost: '127.0.0.1',
      ownerEmail: 'owner@team.test',
      ownerPassword: 'OwnerPassword123!',
      deviceName: 'Owner Center A',
    });
    const portA = snapA.listenPort!;

    const inv = await nodeOwnerA.createTeamInvite({ role: 'member' });
    const joinedC = await nodeTeammateC.joinTeamWithInvite({
      inviteUri: inv.inviteUri,
      email: 'member-c@team.test',
      displayName: 'Teammate C',
      password: 'MemberPassword123!',
      deviceName: 'Teammate C Mac',
    });
    assert.equal(joinedC.status, 'admitted');
    await nodeOwnerA.syncControlLogFromCenter();

    // Teammate C grants Owner A read-only access ONLY to `sess_shared_1`
    const grant = await nodeTeammateC.upsertGrant({
      granteeAccountId: snapA.accountId!,
      scope: { kind: 'session', workspaceId: 'lw_team_c', sessionId: 'sess_shared_1' },
      capabilities: {
        read: true,
        propose: false,
        execute: false,
        executeToolPolicy: 'owner-approve-sensitive',
        hostTerminal: false,
        hostFiles: false,
      },
      transportPolicy: 'relay-only',
    });
    await nodeOwnerA.syncControlLogFromCenter();
    await nodeTeammateC.refreshFreshness();

    // Enable Web on A and connect authenticated browser WSS
    await nodeOwnerA.enableWeb({ password: 'OwnerWebPass!2026' });
    const loginRes = await httpsReq({
      port: portA,
      method: 'POST',
      pathname: '/web/v1/auth/login/password',
      headers: { Host: `127.0.0.1:${portA}`, Origin: `https://127.0.0.1:${portA}`, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { password: 'OwnerWebPass!2026' },
    });
    const cookie = extractCookiePair(loginRes.headers['set-cookie']);
    ws = await openWebBridgeWs({ port: portA, cookie });
    const rpc = createBridgeRpcHelper(ws);

    const logicalC = encodeLogicalMeshWorkspaceId(joinedC.snapshot.deviceId!, 'lw_team_c');
    const platSnap = await rpc.invoke<{ workspaces: Array<{ logicalId: string; readOnly: boolean; originKind: string }> }>(
      'localPlatform.getSnapshot'
    );
    const routeC = platSnap.workspaces.find((w) => w.logicalId === logicalC);
    assert.ok(routeC);
    assert.equal(routeC.originKind, 'shared-with-me');
    assert.equal(routeC.readOnly, true);

    // Cross-account join on workspace-wide `meta` room yields projected-meta containing ONLY `sess_shared_1`!
    rpc.send('loro.subscribe', null);
    rpc.send('loro.send', {
      protocolVersion: 7,
      type: 'join',
      workspaceId: logicalC,
      peerId: 'browser-c-1',
      room: { scope: 'meta' },
    });
    const projPush = await rpc.waitForPush((p) => p.channel === 'mesh.projectedMeta');
    const projectedJson = JSON.stringify(projPush.payload);
    assert.ok(projectedJson.includes('sess_shared_1'));
    assert.ok(projectedJson.includes('Shared Sprint Task'));
    assert.ok(!projectedJson.includes('sess_secret_2'), 'Ungranted session ID leaked!');
    assert.ok(!projectedJson.includes('Top Secret Roadmap'), 'Ungranted session title leaked!');

    // Attempting write/execute on read-only granted session is refused!
    await assert.rejects(
      () =>
        rpc.invoke('sessionControl.send', [
          {
            requestId: 'req-write-denied',
            message: { type: 'session/chat', workspaceId: logicalC, sessionId: 'sess_shared_1', text: 'hi' },
          },
        ]),
      /refused|unauthorized|not authorized|missing_capability/i
    );

    // Revoking the grant immediately blocks further read access!
    await nodeTeammateC.revokeGrant(grant.grantId);
    await nodeOwnerA.syncControlLogFromCenter();
    await assert.rejects(
      () =>
        rpc.invoke('sessionControl.send', [
          {
            requestId: 'req-after-revoke',
            message: { type: 'session/status', workspaceId: logicalC, sessionId: 'sess_shared_1' },
          },
        ]),
      /refused|unauthorized|no_matching_grant/i
    );
  } finally {
    ws?.close();
    await nodeTeammateC.stop();
    nodeTeammateC.close();
    await nodeOwnerA.stop();
    nodeOwnerA.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('T7b/Offline Replica & Custom TLS & In-Process Desktop Bridge: offline K_session replica read + session-scoped /web/v1/resource + Desktop bridge survives disableWeb()', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-web-offline-'));
  const nodeA = new LodyNestMeshNode({
    dataDir: path.join(tmpDir, 'node-a'),
    localHostAdapter: createFakeCliAdapter({
      machineId: 'mach-a',
      workspaces: [{ workspaceId: 'lw_a', name: 'Node A', slug: 'node-a' }],
      sessionsByWs: {},
    }),
  });
  const nodeB = new LodyNestMeshNode({
    dataDir: path.join(tmpDir, 'node-b'),
    localHostAdapter: createFakeCliAdapter({
      machineId: 'mach-b',
      workspaces: [{ workspaceId: 'lw_b', name: 'Offline Box B', slug: 'box-b' }],
      sessionsByWs: {},
    }),
  });

  let ws: MinimalWebSocket | null = null;
  try {
    const snapA = await nodeA.createNetwork({ mode: 'personal', port: 0, listenHost: '127.0.0.1' });
    const portA = snapA.listenPort!;

    const pairing = await nodeA.startPersonalPairing();
    const pendingB = await nodeB.submitPersonalPairingRequest({
      pairUri: pairing.pairUri,
      deviceName: 'Offline Box B',
    });
    await nodeA.approvePersonalPairingRequest({
      lookupId: pairing.lookupId,
      pairSecret: pairing.pairSecret,
    });
    const snapB = await nodeB.finalizePersonalPairingJoin({ pending: pendingB });
    await nodeA.syncControlLogFromCenter();

    // Node B publishes a K_session encrypted replica with an attachment, then goes COMPLETELY OFFLINE!
    await nodeB.publishSessionReplica({
      workspaceId: 'lw_b',
      workspaceDisplayName: 'Offline Box B',
      sessionId: 'sess_offline_1',
      title: 'Saved Before Sleep',
      messages: [{ turnId: 't1', role: 'assistant', text: 'Offline replica history works!', createdAt: Date.now() }],
      attachments: [
        { attachmentId: 'att_1', mimeType: 'text/plain', bytes: Buffer.from('ATTACHMENT_BYTES_OK', 'utf8') },
      ],
    });
    await nodeB.stop();

    // Enable Web on A and connect both a browser WSS client AND an in-process Desktop client
    await nodeA.enableWeb({ password: 'OfflineTestPass!2026' });
    const desktopPushLog: Array<{ ch: string; p: unknown }> = [];
    const desktopClient = nodeA.webBridgeServer!.attachInProcessClient((ch, p) => {
      desktopPushLog.push({ ch, p });
    });

    const loginRes = await httpsReq({
      port: portA,
      method: 'POST',
      pathname: '/web/v1/auth/login/password',
      headers: { Host: `127.0.0.1:${portA}`, Origin: `https://127.0.0.1:${portA}`, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { password: 'OfflineTestPass!2026' },
    });
    const cookie = extractCookiePair(loginRes.headers['set-cookie']);

    ws = await openWebBridgeWs({ port: portA, cookie });
    const rpc = createBridgeRpcHelper(ws);

    // Unified snapshot lists Offline Box B as offline read-only replica!
    const snap = await rpc.invoke<{
      workspaces: Array<{ hostDeviceId: string; cliOnline: boolean; replicaAvailable: boolean; readOnly: boolean }>;
    }>('localPlatform.getSnapshot');
    const offlineRoute = snap.workspaces.find((w) => w.hostDeviceId === snapB.deviceId);
    assert.ok(offlineRoute);
    assert.equal(offlineRoute.cliOnline, false);
    assert.equal(offlineRoute.replicaAvailable, true);
    assert.equal(offlineRoute.readOnly, true);

    // Fetch decrypted offline replica + verify minted session-scoped `/web/v1/resource/...` URL
    const rep = await rpc.invoke<{
      sessions: Array<{
        title: string;
        messages: Array<{ text: string }>;
        attachments: Array<{ resourceUrl: string }>;
      }>;
    }>('mesh.getOfflineReplicas', [{ hostDeviceId: snapB.deviceId, workspaceId: 'lw_b' }]);
    assert.equal(rep.sessions.length, 1);
    assert.equal(rep.sessions[0]!.title, 'Saved Before Sleep');
    assert.equal(rep.sessions[0]!.messages[0]!.text, 'Offline replica history works!');
    const resUrl = rep.sessions[0]!.attachments[0]!.resourceUrl;
    assert.ok(resUrl.startsWith('/web/v1/resource/'));

    // Resource URL works with owning session cookie and fails without cookie (401)
    assert.equal((await httpsReq({ port: portA, method: 'GET', pathname: resUrl })).status, 401);
    const resOk = await httpsReq({ port: portA, method: 'GET', pathname: resUrl, headers: { Cookie: cookie } });
    assert.equal(resOk.status, 200);
    assert.equal(resOk.text, 'ATTACHMENT_BYTES_OK');

    // Disabling Web closes browser WSS immediately, while Desktop in-process client still works!
    const closed = new Promise<number>((r) => ws!.once('close', (code) => r(code)));
    nodeA.disableWeb();
    assert.equal(await closed, 4001);

    const desktopWorkspaces = await desktopClient.invoke<unknown[]>('mesh.listWorkspaces');
    assert.ok(Array.isArray(desktopWorkspaces) && desktopWorkspaces.length >= 1);
    desktopClient.dispose();
  } finally {
    ws?.close();
    await nodeB.stop();
    nodeB.close();
    await nodeA.stop();
    nodeA.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =============================================================================
// TEST T10: Security Audit Regressions (Critical #1, High #2, High #3, High #4)
// =============================================================================

test('T10: Security audit regressions — cross-account RPC fail-closed + resource XSS sandbox + out-of-process WS session revocation + SNI custom TLS preserves Mesh CA', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-web-t10-'));
  let wallMs = Date.now();

  const nodeA = new LodyNestMeshNode({
    dataDir: path.join(tmpDir, 'team-a'),
    localHostAdapter: createFakeCliAdapter({
      machineId: 'mach-a',
      workspaces: [{ workspaceId: 'lw_a', name: 'Owner A', slug: 'owner-a' }],
      sessionsByWs: {},
    }),
    getClock: () => ({ wallMs, monotonicMs: wallMs }),
  });
  const nodeC = new LodyNestMeshNode({
    dataDir: path.join(tmpDir, 'team-c'),
    localHostAdapter: createFakeCliAdapter({
      machineId: 'mach-c',
      workspaces: [{ workspaceId: 'lw_c', name: 'Member C', slug: 'member-c' }],
      sessionsByWs: {
        lw_c: [
          { workspaceId: 'lw_c', sessionId: 'sess_shared_1', title: 'Shared Session', status: 'idle', updatedAt: wallMs },
          { workspaceId: 'lw_c', sessionId: 'sess_secret_2', title: 'Secret Session', status: 'idle', updatedAt: wallMs },
        ],
      },
    }),
    getClock: () => ({ wallMs, monotonicMs: wallMs }),
  });

  let ws: MinimalWebSocket | null = null;
  try {
    const snapA = await nodeA.createNetwork({
      mode: 'team',
      port: 0,
      listenHost: '127.0.0.1',
      ownerEmail: 'owner@audit.test',
      ownerPassword: 'OwnerPassword123!',
      deviceName: 'Audit Center A',
    });
    const portA = snapA.listenPort!;

    const inv = await nodeA.createTeamInvite({ role: 'member' });
    const joinedC = await nodeC.joinTeamWithInvite({
      inviteUri: inv.inviteUri,
      email: 'member@audit.test',
      displayName: 'Member C',
      password: 'MemberPassword123!',
      deviceName: 'Audit Member C',
    });
    assert.equal(joinedC.status, 'admitted');
    await nodeA.syncControlLogFromCenter();

    // Grant A read + execute (with owner-approve-sensitive, NO hostFiles) strictly on `sess_shared_1`
    await nodeC.upsertGrant({
      granteeAccountId: snapA.accountId!,
      scope: { kind: 'session', workspaceId: 'lw_c', sessionId: 'sess_shared_1' },
      capabilities: {
        read: true,
        propose: false,
        execute: true,
        executeToolPolicy: 'owner-approve-sensitive',
        hostTerminal: false,
        hostFiles: false,
      },
      transportPolicy: 'relay-only',
    });
    await nodeA.syncControlLogFromCenter();
    await nodeC.refreshFreshness();

    // Publish an offline replica with malicious HTML + SVG attachments AND a benign text attachment (High #2)
    await nodeC.publishSessionReplica({
      workspaceId: 'lw_c',
      workspaceDisplayName: 'Member C',
      sessionId: 'sess_shared_1',
      title: 'Shared Session',
      messages: [{ turnId: 't1', role: 'user', text: 'xss test', createdAt: wallMs }],
      attachments: [
        { attachmentId: 'att_html', mimeType: 'text/html', bytes: Buffer.from('<script>alert(1)</script>', 'utf8') },
        { attachmentId: 'att_svg', mimeType: 'image/svg+xml', bytes: Buffer.from('<svg onload="alert(1)"/>', 'utf8') },
        { attachmentId: 'att_txt', mimeType: 'text/plain', bytes: Buffer.from('SAFE_TEXT', 'utf8') },
      ],
    });

    await nodeA.enableWeb({ password: 'AuditWebPass!2026' });
    const loginRes = await httpsReq({
      port: portA,
      method: 'POST',
      pathname: '/web/v1/auth/login/password',
      headers: { Host: `127.0.0.1:${portA}`, Origin: `https://127.0.0.1:${portA}`, [WEB_CSRF_HEADER_NAME]: '1' },
      body: { password: 'AuditWebPass!2026' },
    });
    assert.equal(loginRes.status, 200);
    const cookie = extractCookiePair(loginRes.headers['set-cookie']);
    ws = await openWebBridgeWs({ port: portA, cookie });
    const rpc = createBridgeRpcHelper(ws);
    const logicalC = encodeLogicalMeshWorkspaceId(joinedC.snapshot.deviceId!, 'lw_c');

    // --- Critical #1a: Parameter shadowing (outer granted sessionId vs inner private params.sessionId) MUST fail! ---
    await assert.rejects(
      () =>
        rpc.invoke('machineRpc.send', [
          {
            workspaceId: logicalC,
            sessionId: 'sess_shared_1',
            method: 'session/history-read',
            params: { sessionId: 'sess_secret_2' },
          },
        ]),
      /Conflicting sessionId|session_id_mismatch/i
    );

    // --- Critical #1b: Cross-account workspace-wide enumeration (`session/live-status` or missing `sessionId`) MUST fail! ---
    await assert.rejects(
      () =>
        rpc.invoke('sessionControl.send', [
          { requestId: 'req-enum-sc', message: { type: 'session/live-status', workspaceId: logicalC } },
        ]),
      /explicit granted sessionId|not permitted|cross_account/i
    );
    await assert.rejects(
      () =>
        rpc.invoke('machineRpc.send', [
          { workspaceId: logicalC, sessionId: 'sess_shared_1', method: 'session/live-status', params: {} },
        ]),
      /not permitted|cross_account/i
    );
    await assert.rejects(
      () =>
        rpc.invoke('sessionControl.automation', [
          { workspaceId: logicalC, command: { type: 'list', sessionId: 'sess_shared_1' } },
        ]),
      /workspace-scoped grant|not permitted|refused/i
    );
    await assert.rejects(
      () =>
        rpc.invoke('localProjects.list', [logicalC]),
      /workspace-scoped grant|refused|action_not_permitted|host_capability_disabled/i
    );
    await assert.rejects(
      () =>
        rpc.invoke('localProjects.control', [
          { workspaceId: logicalC, type: 'list', sessionId: 'sess_shared_1' },
        ]),
      /workspace-scoped grant|refused|action_not_permitted|host_capability_disabled/i
    );

    // --- Critical #1c: `file/preview` & `code-collab/*` require `hostFiles` capability (NOT bare `read`) & unknown methods fail-closed ---
    await assert.rejects(
      () =>
        rpc.invoke('machineRpc.send', [
          { workspaceId: logicalC, sessionId: 'sess_shared_1', method: 'file/preview', params: { sessionId: 'sess_shared_1', path: 'secret.txt' } },
        ]),
      /action_not_permitted|host_capability_disabled|refused|unauthorized/i
    );
    await assert.rejects(
      () =>
        rpc.invoke('machineRpc.send', [
          { workspaceId: logicalC, sessionId: 'sess_shared_1', method: 'unknown/secret-mutation', params: { sessionId: 'sess_shared_1' } },
        ]),
      /not permitted|cross_account/i
    );
    // Cross-account single-session execute MUST NOT be able to invoke host-global `machine/*` operations!
    await assert.rejects(
      () =>
        rpc.invoke('machineRpc.send', [
          { workspaceId: logicalC, sessionId: 'sess_shared_1', method: 'machine/restart', params: { sessionId: 'sess_shared_1' } },
        ]),
      /not permitted|cross_account/i
    );

    // --- Critical #1d: Allowed cross-account execute injects `requireOwnerToolApproval: true` ---
    const scExec = await rpc.invoke<{ ok: boolean }>('sessionControl.send', [
      {
        requestId: 'req-exec-sc',
        message: { type: 'session/chat', workspaceId: logicalC, sessionId: 'sess_shared_1', text: 'hello' },
      },
    ]);
    assert.equal(scExec.ok, true);
    const scAck = await rpc.waitForPush(
      (p) =>
        p.channel === 'sessionControl.response' &&
        (p.payload as { requestId?: string })?.requestId === 'req-exec-sc'
    );
    assert.equal(
      ((scAck.payload as { response?: { requireOwnerToolApproval?: boolean } }).response)?.requireOwnerToolApproval,
      true
    );

    const mrExec = await rpc.invoke<{ ok: boolean; result?: { requireOwnerToolApproval?: boolean; sessionId?: string } }>(
      'machineRpc.send',
      [{ workspaceId: logicalC, sessionId: 'sess_shared_1', method: 'session/chat', params: { text: 'hello rpc' } }]
    );
    assert.equal(mrExec.ok, true);
    assert.equal(mrExec.result?.requireOwnerToolApproval, true);
    assert.equal(mrExec.result?.sessionId, 'sess_shared_1');

    // --- High #2: `/web/v1/resource/*` neutralizes HTML & SVG XSS via sandbox CSP + attachment download ---
    const rep = await rpc.invoke<{
      sessions: Array<{ attachments: Array<{ attachmentId: string; resourceUrl: string }> }>;
    }>('mesh.getOfflineReplicas', [{ hostDeviceId: joinedC.snapshot.deviceId, workspaceId: 'lw_c' }]);
    assert.equal(rep.sessions.length, 1);
    const attMap = new Map(rep.sessions[0]!.attachments.map((a) => [a.attachmentId, a.resourceUrl]));

    const htmlRes = await httpsReq({ port: portA, method: 'GET', pathname: attMap.get('att_html')!, headers: { Cookie: cookie } });
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.headers['content-type'], 'application/octet-stream');
    assert.equal(htmlRes.headers['content-disposition'], 'attachment');
    assert.equal(htmlRes.headers['content-security-policy'], "default-src 'none'; sandbox");
    assert.equal(htmlRes.headers['x-content-type-options'], 'nosniff');

    const svgRes = await httpsReq({ port: portA, method: 'GET', pathname: attMap.get('att_svg')!, headers: { Cookie: cookie } });
    assert.equal(svgRes.status, 200);
    assert.equal(svgRes.headers['content-type'], 'application/octet-stream');
    assert.equal(svgRes.headers['content-disposition'], 'attachment');
    assert.equal(svgRes.headers['content-security-policy'], "default-src 'none'; sandbox");

    const txtRes = await httpsReq({ port: portA, method: 'GET', pathname: attMap.get('att_txt')!, headers: { Cookie: cookie } });
    assert.equal(txtRes.status, 200);
    assert.equal(txtRes.headers['content-type'], 'text/plain; charset=utf-8');
    assert.equal(txtRes.headers['content-security-policy'], "default-src 'none'; sandbox");

    // --- High #4: Custom TLS pre-validation + SNI scoping preserves built-in Private Root CA for Mesh Peers ---
    const badCertPath = path.join(tmpDir, 'bad-cert.pem');
    const badKeyPath = path.join(tmpDir, 'bad-key.pem');
    fs.writeFileSync(badCertPath, 'NOT A PEM CERT');
    fs.writeFileSync(badKeyPath, 'NOT A PEM KEY');
    assert.throws(
      () => nodeA.setWebCustomTlsCert({ certPath: badCertPath, keyPath: badKeyPath }),
      /invalid or mismatched/i
    );
    assert.equal(nodeA.getWebAdminSnapshot().customTlsCertPath, null);

    // Generate valid separate CA + custom leaf cert for `custom-web.example`
    const extCa = generatePrivateRootCa({ commonName: 'External Test CA' });
    const extLeaf = generateServerLeafCert({
      caCertPem: extCa.certPem,
      caKeyPem: extCa.keyPem,
      commonName: 'custom-web.example',
      dnsNames: ['custom-web.example'],
    });
    const customCertPath = path.join(tmpDir, 'custom-web.crt');
    const customKeyPath = path.join(tmpDir, 'custom-web.key');
    fs.writeFileSync(customCertPath, extLeaf.certPem);
    fs.writeFileSync(customKeyPath, extLeaf.keyPem);
    nodeA.setWebCustomTlsCert({ certPath: customCertPath, keyPath: customKeyPath });

    // SNI matching `custom-web.example` receives the custom leaf cert!
    const customPeerCert = await new Promise<tls.PeerCertificate>((resolve, reject) => {
      const sock = tls.connect(
        { host: '127.0.0.1', port: portA, servername: 'custom-web.example', rejectUnauthorized: false },
        () => {
          const cert = sock.getPeerCertificate();
          sock.end();
          resolve(cert);
        }
      );
      sock.once('error', reject);
    });
    assert.equal(customPeerCert.subject.CN, 'custom-web.example');

    // Default / Mesh Peer connection (no matching SNI) STILL receives built-in Private Root CA leaf cert!
    const defaultPeerCert = await new Promise<tls.PeerCertificate>((resolve, reject) => {
      const sock = tls.connect(
        { host: '127.0.0.1', port: portA, rejectUnauthorized: false },
        () => {
          const cert = sock.getPeerCertificate();
          sock.end();
          resolve(cert);
        }
      );
      sock.once('error', reject);
    });
    assert.notEqual(defaultPeerCert.subject.CN, 'custom-web.example');
    // And real Mesh Peer `nodeC` still authenticates & syncs cleanly against Center A's Private Root CA!
    await nodeC.refreshFreshness();

    // --- High #3b: WS `ping` heartbeat must NOT extend `lastSeenAt` (idle timeout remains enforceable!) ---
    const initialLastSeen = nodeA.getWebAdminSnapshot().activeSessions[0]!.lastSeenAt;
    wallMs += 60_000;
    const pongWait = new Promise<void>((resolve) => {
      const onMsg = (data: unknown) => {
        if (typeof data === 'string' && data.includes('"t":"pong"')) {
          ws!.off('message', onMsg);
          resolve();
        }
      };
      ws!.on('message', onMsg);
    });
    ws.sendText(JSON.stringify({ t: 'ping', id: 'idle-check-1' }));
    await pongWait;
    assert.equal(nodeA.getWebAdminSnapshot().activeSessions[0]!.lastSeenAt, initialLastSeen);

    // --- High #3: Out-of-process SQLite session revocation immediately terminates live WS on next message ---
    const externalStore = new MeshSqliteStore(path.join(tmpDir, 'team-a', 'mesh.sqlite'));
    try {
      externalStore.revokeAllWebSessions(wallMs + 1);
    } finally {
      externalStore.close();
    }
    const wsClosed = new Promise<number>((resolve) => ws!.once('close', (code) => resolve(code)));
    // Trigger per-message revalidation against SQLite
    rpc.send('loro.subscribe', null);
    assert.equal(await wsClosed, 4001);
  } finally {
    ws?.close();
    await nodeC.stop();
    nodeC.close();
    await nodeA.stop();
    nodeA.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =============================================================================
// TEST T11: Strict Real Upstream CLI Protocol Conformance
// (`connectedWorkspaces`, `workspace-catalog.json`, NDJSON stream envelopes,
// strict `.strict()` `/local-project-control` & `/automation-control`, slug dedup)
// =============================================================================

test('T11: Real upstream CLI protocol conformance — connectedWorkspaces, workspace-catalog fallback, NDJSON stream envelopes, strict project/automation RPCs, and headless remote data-plane readiness', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-web-t11-'));
  const localDirA = path.join(tmpDir, 'cli-a-data');
  const localDirB = path.join(tmpDir, 'cli-b-data');
  fs.mkdirSync(localDirA, { recursive: true });
  fs.mkdirSync(path.join(localDirB, 'run'), { recursive: true });

  // Node A: CLI daemon NOT running, only workspace-catalog.json + machine-id exist
  fs.writeFileSync(path.join(localDirA, 'machine-id'), 'mach-catalog-only-a\n');
  fs.writeFileSync(
    path.join(localDirA, 'workspace-catalog.json'),
    JSON.stringify({
      version: 1,
      identity: { userId: 'local:catalog-user-a-001', name: 'Local' },
      machine: { machineId: 'mach-catalog-only-a' },
      workspaces: [
        {
          workspaceId: 'lw_real_a',
          name: 'Local A',
          slug: 'local',
          role: 'owner',
          state: 'active',
          cachedAt: Date.now(),
        },
      ],
      sessions: [],
    })
  );

  // Node B: STRICT real upstream CLI simulator (NO legacy `workspaces` field on `/state`!)
  const tokenB = crypto.randomBytes(16).toString('hex');
  const sockBaseB = path.join(os.tmpdir(), `lody-strict-cli-${crypto.randomBytes(4).toString('hex')}`);
  const probeSockB = `${sockBaseB}-probe.sock`;
  const ctrlSockB = `${sockBaseB}-ctrl.sock`;
  const dpSockB = `${sockBaseB}-dp.sock`;

  const probeSrvB = http.createServer((req, res) => {
    if (req.url === '/healthz') {
      const body = JSON.stringify({
        ok: true,
        machineId: 'mach-strict-b',
        pid: process.pid,
        cliVersion: '0.25.0-upstream',
        homeDir: '/Users/strict-b',
      });
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
      res.end(body);
      return;
    }
    if (req.url === '/state') {
      // Exact upstream `CliRuntimeState`: ONLY `connectedWorkspaces` (NO `workspaces`!)
      const body = JSON.stringify({
        schemaVersion: 1,
        phase: 'running',
        startupStage: 'ready',
        connectivity: 'online',
        machineId: 'mach-strict-b',
        pid: process.pid,
        updatedAtMs: Date.now(),
        issues: [],
        connectedWorkspaces: [
          {
            id: 'lw_real_b',
            name: 'Local B',
            slug: null,
            role: 'owner',
            backendConnection: 'disconnected',
          },
        ],
      });
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
      res.end(body);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  const ctrlSrvB = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<string, unknown>;
      if (body.machineId !== 'mach-strict-b') {
        const errBody = JSON.stringify({ ok: false, error: 'machine_mismatch' });
        res.writeHead(403, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(errBody) });
        res.end(errBody);
        return;
      }

      if (req.url === '/session-control') {
        const accept = String(req.headers.accept ?? '');
        if (!accept.includes('application/x-ndjson')) {
          const errBody = JSON.stringify({ ok: false, error: 'missing_ndjson_accept' });
          res.writeHead(400, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(errBody) });
          res.end(errBody);
          return;
        }
        if (body.sessionId === 'sess_truncated') {
          // Simulate daemon crash mid-stream before emitting `{ kind: 'complete' }`
          res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8' });
          res.end(
            `${JSON.stringify({
              kind: 'response',
              response: { type: 'session/chat_ack', sessionId: 'sess_truncated', userTurnId: 't_trunc' },
            })}\n`
          );
          return;
        }
        // Stream real upstream `{ kind: 'response', response }` + `{ kind: 'complete' }` with split UTF-8 bytes
        res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8' });
        const frame1 = Buffer.from(
          `${JSON.stringify({
            kind: 'response',
            response: {
              type: 'session/chat_ack',
              sessionId: body.sessionId,
              userTurnId: body.userTurnId ?? 'turn_1',
              note: '你好世界🚀',
            },
          })}\n`,
          'utf8'
        );
        // Deliberately split a multi-byte UTF-8 sequence across two chunks
        const splitAt = frame1.indexOf(Buffer.from('好', 'utf8')) + 1;
        res.write(frame1.subarray(0, splitAt));
        res.write(frame1.subarray(splitAt));
        res.write(
          `${JSON.stringify({
            kind: 'response',
            response: {
              type: 'session/chat_response',
              sessionId: body.sessionId,
              success: true,
            },
          })}\n`
        );
        res.end(`${JSON.stringify({ kind: 'complete' })}\n`);
        return;
      }

      if (req.url === '/automation-control') {
        const cmd = (body.command ?? {}) as Record<string, unknown>;
        if (cmd.type === 'list') {
          if (typeof cmd.sessionId !== 'string' || !cmd.sessionId) {
            const errBody = JSON.stringify({ ok: false, error: 'missing_command_session_id' });
            res.writeHead(400, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(errBody) });
            res.end(errBody);
            return;
          }
          const resp = JSON.stringify({
            ok: true,
            result: [{ id: 'wait_1', sessionId: cmd.sessionId, state: 'waiting', nextCheckAt: Date.now() + 5000 }],
          });
          res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(resp) });
          res.end(resp);
          return;
        }
        if (cmd.type === 'cancel') {
          // Upstream `automationCommandSchema` for `cancel` is `.strict()` and forbids `sessionId`
          if ('sessionId' in cmd || typeof cmd.id !== 'string') {
            const errBody = JSON.stringify({ ok: false, error: 'strict_cancel_schema_violation' });
            res.writeHead(400, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(errBody) });
            res.end(errBody);
            return;
          }
          const resp = JSON.stringify({ ok: true, result: { cancelled: true } });
          res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(resp) });
          res.end(resp);
          return;
        }
      }

      if (req.url === '/local-project-control') {
        if (body.type === 'local-project/git-state') {
          const allowed = new Set(['type', 'machineId', 'workspaceId', 'localProjectId']);
          if (Object.keys(body).some((k) => !allowed.has(k))) {
            const errBody = JSON.stringify({ ok: false, type: body.type, error: 'strict_violation' });
            res.writeHead(400, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(errBody) });
            res.end(errBody);
            return;
          }
          const resp = JSON.stringify({
            ok: true,
            type: 'local-project/git-state',
            result: { isGitRepo: true, branch: 'main', dirty: false },
          });
          res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(resp) });
          res.end(resp);
          return;
        }
        if (body.type === 'local-project/list-roots') {
          // Strictly forbids `workspaceId`
          if ('workspaceId' in body) {
            const errBody = JSON.stringify({ ok: false, type: body.type, error: 'workspaceId_forbidden' });
            res.writeHead(400, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(errBody) });
            res.end(errBody);
            return;
          }
          const resp = JSON.stringify({
            ok: true,
            type: 'local-project/list-roots',
            result: { roots: ['/Users/strict-b'] },
          });
          res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(resp) });
          res.end(resp);
          return;
        }
      }

      res.writeHead(404);
      res.end();
    });
  });

  const dpSrvB = net.createServer((sock) => {
    let authed = false;
    let buf = '';
    sock.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      let idx: number;
      while ((idx = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        const msg = JSON.parse(line) as Record<string, unknown>;
        if (!authed) {
          if (msg.type === 'authenticate' && msg.token === tokenB) {
            authed = true;
            sock.write(`${JSON.stringify({ type: 'authenticated' })}\n`);
          } else {
            sock.destroy();
          }
        }
      }
    });
  });

  await Promise.all([
    new Promise<void>((r) => probeSrvB.listen(probeSockB, r)),
    new Promise<void>((r) => ctrlSrvB.listen(ctrlSockB, r)),
    new Promise<void>((r) => dpSrvB.listen(dpSockB, r)),
  ]);

  fs.writeFileSync(
    path.join(localDirB, 'run', 'daemon.json'),
    JSON.stringify({
      pid: process.pid,
      socketPath: probeSockB,
      controlSocketPath: ctrlSockB,
      dataPlaneSocketPath: dpSockB,
      token: tokenB,
      version: '0.25.0-upstream',
    })
  );

  const nodeA = new LodyNestMeshNode({
    dataDir: path.join(tmpDir, 'node-a'),
    localHostAdapter: new UpstreamLocalCliIpcAdapter({ localDataDir: localDirA }),
  });
  const nodeB = new LodyNestMeshNode({
    dataDir: path.join(tmpDir, 'node-b'),
    localHostAdapter: new UpstreamLocalCliIpcAdapter({ localDataDir: localDirB }),
  });

  let ws: MinimalWebSocket | null = null;
  try {
    const snapA = await nodeA.createNetwork({
      mode: 'personal',
      port: 0,
      listenHost: '127.0.0.1',
      deviceName: 'Entry A (Offline CLI)',
    });
    const portA = snapA.listenPort!;

    const pairing = await nodeA.startPersonalPairing();
    const pendingB = await nodeB.submitPersonalPairingRequest({
      pairUri: pairing.pairUri,
      deviceName: 'Strict Upstream Host B',
      deviceClass: 'headless-host',
    });
    await nodeA.approvePersonalPairingRequest({
      lookupId: pairing.lookupId,
      pairSecret: pairing.pairSecret,
    });
    const snapB = await nodeB.finalizePersonalPairingJoin({ pending: pendingB });

    await nodeA.enableWeb({ password: 'StrictWebPassword!2026' });
    const loginRes = await httpsReq({
      port: portA,
      method: 'POST',
      pathname: '/web/v1/auth/login/password',
      headers: {
        Host: `127.0.0.1:${portA}`,
        Origin: `https://127.0.0.1:${portA}`,
        [WEB_CSRF_HEADER_NAME]: '1',
      },
      body: { password: 'StrictWebPassword!2026' },
    });
    assert.equal(loginRes.status, 200);
    const cookie = extractCookiePair(loginRes.headers['set-cookie']);

    ws = await openWebBridgeWs({ port: portA, cookie });
    const rpc = createBridgeRpcHelper(ws);

    // 1. `localPlatform.getSnapshot` resolves BOTH catalog-only Node A AND `connectedWorkspaces`-only Node B!
    const snapshot = await rpc.invoke<{
      userId: string;
      workspace: { workspaceId: string; slug: string };
      workspaces: Array<{ logicalId: string; slug: string; cliOnline: boolean; machineId: string | null }>;
    } | null>('localPlatform.getSnapshot');
    assert.ok(snapshot, 'localPlatform.getSnapshot must NOT return null (regression for local_workspace_starting)');
    assert.equal(snapshot.userId, 'local:catalog-user-a-001');
    const logicalB = encodeLogicalMeshWorkspaceId(snapB.deviceId!, 'lw_real_b');
    const routeA = snapshot.workspaces.find((w) => w.logicalId === 'lw_real_a');
    const routeB = snapshot.workspaces.find((w) => w.logicalId === logicalB);
    assert.ok(routeA, 'Expected local catalog workspace A');
    assert.equal(routeA.cliOnline, false);
    assert.equal(routeA.machineId, 'mach-catalog-only-a');
    assert.equal(routeA.slug, 'local');
    assert.ok(routeB, 'Expected remote workspace B discovered via `connectedWorkspaces`');
    assert.equal(routeB.cliOnline, true);
    assert.equal(routeB.machineId, 'mach-strict-b');
    assert.notEqual(routeB.slug, routeA.slug, 'Remote workspace slug must not collide with local slug');

    // 2. Data plane reports ready even when Entry Node A has NO local CLI daemon, because Node B is online!
    assert.equal(await rpc.invoke<boolean>('loro.isConnected'), true);

    // 3. `/session-control` sends `Accept: application/x-ndjson`, overwrites stale machineId,
    //    unwraps `{ kind: 'response', response }` with split UTF-8, and returns `{ ok: true, responses: [...] }`!
    const scRes = await rpc.invoke<{ ok: boolean; responses: Array<Record<string, unknown>> }>(
      'sessionControl.send',
      [
        {
          requestId: 'req-strict-sc-1',
          message: {
            type: 'session/chat',
            workspaceId: logicalB,
            machineId: 'stale-wrong-machine-id',
            sessionId: 'sess_1',
            userTurnId: 'turn_1',
          },
        },
      ]
    );
    assert.equal(scRes.ok, true);
    assert.equal(scRes.responses.length, 2);
    assert.equal(scRes.responses[0]!.type, 'session/chat_ack');
    assert.equal(scRes.responses[0]!.note, '你好世界🚀');
    assert.equal(scRes.responses[1]!.type, 'session/chat_response');
    const scPush = await rpc.waitForPush(
      (p) =>
        p.channel === 'sessionControl.response' &&
        (p.payload as { requestId?: string })?.requestId === 'req-strict-sc-1' &&
        (p.payload as { response?: { type?: string } })?.response?.type === 'session/chat_ack'
    );
    assert.equal(
      ((scPush.payload as { response?: { note?: string } }).response)?.note,
      '你好世界🚀'
    );

    // 4. `localProjects.getGitState` maps to strict `local-project/git-state` & unwraps `result`
    const gitState = await rpc.invoke<{ isGitRepo: boolean; branch: string }>(
      'localProjects.getGitState',
      [logicalB, 'proj_1']
    );
    assert.equal(gitState.isGitRepo, true);
    assert.equal(gitState.branch, 'main');

    // 5. `localProjects.control` for `local-project/list-roots` routes by `machineId` & forbids `workspaceId`
    const rootsRes = await rpc.invoke<{ ok: boolean; result: { roots: string[] } }>(
      'localProjects.control',
      [{ type: 'local-project/list-roots', machineId: 'mach-strict-b' }]
    );
    assert.equal(rootsRes.ok, true);
    assert.deepEqual(rootsRes.result.roots, ['/Users/strict-b']);

    // 6. `sessionControl.automation` matches upstream Electron IPC (`list` injects `sessionId`, `cancel` omits it)
    const listAuto = await rpc.invoke<{ type: string; waits: Array<{ id: string; sessionId: string }> }>(
      'sessionControl.automation',
      [{ workspaceId: logicalB, machineId: 'mach-strict-b', sessionId: 'sess_1', command: { type: 'list' } }]
    );
    assert.equal(listAuto.type, 'list');
    assert.equal(listAuto.waits[0]!.id, 'wait_1');
    assert.equal(listAuto.waits[0]!.sessionId, 'sess_1');

    const cancelAuto = await rpc.invoke<{ type: string }>('sessionControl.automation', [
      {
        workspaceId: logicalB,
        machineId: 'mach-strict-b',
        sessionId: 'sess_1',
        command: { type: 'cancel', id: 'wait_1' },
      },
    ]);
    assert.equal(cancelAuto.type, 'cancel');

    // 7. Audit regressions:
    // 7a. Unknown/offline machineId MUST fail closed (never silently fall back to local host A!)
    await assert.rejects(
      () =>
        rpc.invoke('localProjects.control', [
          { type: 'local-project/list-roots', machineId: 'mach-offline-ghost' },
        ]),
      /Unknown or offline Mesh machine/i
    );
    // 7b. Automation cancel for an unowned wait ID MUST be rejected via list-before-cancel check
    await assert.rejects(
      () =>
        rpc.invoke('sessionControl.automation', [
          {
            workspaceId: logicalB,
            machineId: 'mach-strict-b',
            sessionId: 'sess_1',
            command: { type: 'cancel', id: 'wait_other_session' },
          },
        ]),
      /automation_not_found/i
    );
    // 7c. Truncated NDJSON stream missing `{ kind: 'complete' }` MUST fail with `stream_incomplete`
    const truncRes = await rpc.invoke<{ ok: boolean; error?: string }>('sessionControl.send', [
      {
        requestId: 'req-strict-sc-trunc',
        message: {
          type: 'session/chat',
          workspaceId: logicalB,
          sessionId: 'sess_truncated',
          userTurnId: 't_trunc',
        },
      },
    ]);
    assert.equal(truncRes.ok, false);
    assert.equal(truncRes.error, 'stream_incomplete');
    // 7d. Non-JSON binary local attachment IPCs fail cleanly without misrouting `[object Object]`
    const imgPrep = await rpc.invoke<{ ok: boolean; error?: string }>(
      'localProjects.prepareLocalImage',
      [{ workspaceId: logicalB, sessionId: 'sess_1' }]
    );
    assert.equal(imgPrep.ok, false);
    assert.equal(imgPrep.error, 'unsupported_in_web');

    // 7e. Built-in public favicon fallback returns 200 SVG even without webDistDir favicon.ico
    const favRes = await httpsReq({
      port: portA,
      method: 'GET',
      pathname: '/favicon.ico',
    });
    assert.equal(favRes.status, 200);
    assert.match(String(favRes.headers['content-type'] ?? ''), /image\/svg\+xml/i);

    // 7f. Benign browser shell IPCs used during boot and Settings About never fail as unsupported
    assert.equal(await rpc.invoke('app.consumePendingLocalClear'), null);
    assert.deepEqual(await rpc.invoke('app.getDefaultLinkHandler'), { isDefault: false });
    assert.deepEqual(await rpc.invoke('app.getAppIconState'), {
      supported: false,
      current: 'default',
      available: [],
    });
    assert.equal(await rpc.invoke('app.isOnboardingCompleted'), true);

    // 7g. Complete zero-network auth stub surface prevents sidebar useWorkspaceMembers TypeError
    const { webMeshAuthClient } = await import('../../../apps/web-mesh/src/web-mesh-auth-stub.ts');
    assert.equal(typeof webMeshAuthClient.useSession, 'function');
    assert.equal(typeof webMeshAuthClient.useActiveOrganization, 'function');
    assert.equal(typeof webMeshAuthClient.useListOrganizations, 'function');
    assert.equal(webMeshAuthClient.useActiveOrganization().data, null);
    assert.deepEqual(webMeshAuthClient.useListOrganizations().data, []);
    assert.equal(typeof webMeshAuthClient.organization.setActive, 'function');
    assert.equal(typeof webMeshAuthClient.$store.atoms.session.get, 'function');

    // 7h. Offline paired Mesh peer must NOT stall localPlatform.getSnapshot() past bounded discovery timeout
    await nodeB.stop();
    const offlineStart = Date.now();
    const offlineSnap = await rpc.invoke<{ workspaces: Array<{ logicalId: string }> } | null>(
      'localPlatform.getSnapshot'
    );
    const offlineElapsed = Date.now() - offlineStart;
    assert.ok(offlineSnap && offlineSnap.workspaces.length >= 1);
    assert.ok(
      offlineElapsed < 8_000,
      `localPlatform.getSnapshot with offline peer took ${offlineElapsed}ms (must stay well below 30s boot gate)`
    );

    // 7i. resolveDefaultMeshDataDir respects LODYNEST_HOME isolation and prefers LODYNEST_MESH_DATA_DIR
    const { resolveDefaultMeshDataDir } = await import('../src/mesh-node.ts');
    const prevMeshEnv = process.env.LODYNEST_MESH_DATA_DIR;
    const prevHomeEnv = process.env.LODYNEST_HOME;
    try {
      delete process.env.LODYNEST_MESH_DATA_DIR;
      process.env.LODYNEST_HOME = path.join(tmpDir, 'isolated-home');
      assert.equal(resolveDefaultMeshDataDir(), path.join(tmpDir, 'isolated-home', 'mesh'));
      process.env.LODYNEST_MESH_DATA_DIR = path.join(tmpDir, 'explicit-mesh');
      assert.equal(resolveDefaultMeshDataDir(), path.join(tmpDir, 'explicit-mesh'));
      assert.equal(resolveDefaultMeshDataDir(path.join(tmpDir, 'arg-mesh')), path.join(tmpDir, 'arg-mesh'));
    } finally {
      if (prevMeshEnv === undefined) delete process.env.LODYNEST_MESH_DATA_DIR;
      else process.env.LODYNEST_MESH_DATA_DIR = prevMeshEnv;
      if (prevHomeEnv === undefined) delete process.env.LODYNEST_HOME;
      else process.env.LODYNEST_HOME = prevHomeEnv;
    }
  } finally {
    ws?.close();
    await nodeB.stop();
    nodeB.close();
    await nodeA.stop();
    nodeA.close();
    await Promise.all([
      new Promise<void>((r) => probeSrvB.close(() => r())),
      new Promise<void>((r) => ctrlSrvB.close(() => r())),
      new Promise<void>((r) => dpSrvB.close(() => r())),
    ]);
    for (const p of [probeSockB, ctrlSockB, dpSockB]) {
      try {
        fs.unlinkSync(p);
      } catch {
        // Ignore
      }
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('T12: Upstream Machine RPC action classification for agent-config, git-host-control, memory, and sorbet', async () => {
  const { classifySameAccountMachineRpcAction } = await import('../src/local-cli-bridge.ts');

  assert.equal(classifySameAccountMachineRpcAction('machine/agent-config', { params: { action: 'list' } }), 'read');
  assert.equal(
    classifySameAccountMachineRpcAction('machine/agent-config', { params: { action: 'approvals' } }),
    'read'
  );
  assert.equal(classifySameAccountMachineRpcAction('machine/agent-config', { params: { action: 'save' } }), 'execute');
  assert.equal(
    classifySameAccountMachineRpcAction('machine/agent-config', { params: { action: 'approve' } }),
    'execute'
  );
  assert.equal(
    classifySameAccountMachineRpcAction('machine/agent-config', { params: { action: 'delete' } }),
    'execute'
  );

  assert.equal(classifySameAccountMachineRpcAction('machine/git-host-control', { params: { action: 'list' } }), 'read');
  assert.equal(
    classifySameAccountMachineRpcAction('machine/git-host-control', { params: { action: 'mr-get-details' } }),
    'read'
  );
  assert.equal(
    classifySameAccountMachineRpcAction('machine/git-host-control', { params: { action: 'upsert' } }),
    'execute'
  );
  assert.equal(
    classifySameAccountMachineRpcAction('machine/git-host-control', { params: { action: 'mr-action' } }),
    'execute'
  );

  assert.equal(classifySameAccountMachineRpcAction('machine/memory', { params: { action: 'list', fresh: true } }), 'read');
  assert.equal(classifySameAccountMachineRpcAction('machine/memory', { params: { action: 'create' } }), 'execute');
  assert.equal(classifySameAccountMachineRpcAction('machine/memory', { params: { action: 'connect' } }), 'execute');

  assert.equal(classifySameAccountMachineRpcAction('sorbet/host-settings-get', { params: {} }), 'read');
  assert.equal(classifySameAccountMachineRpcAction('sorbet/host-settings-update', { params: {} }), 'execute');
  assert.equal(classifySameAccountMachineRpcAction('sorbet/credentials-list', { params: {} }), 'read');
  assert.equal(classifySameAccountMachineRpcAction('sorbet/credentials-set', { params: {} }), 'execute');
});

test('T13: Upstream session-control timeout budgets, binary-status read classification, and includeRuntimeUpdate / includeDisplayNames pass-through', async () => {
  const { resolveMeshSessionControlTimeoutMs } = await import('../src/local-cli-bridge.ts');

  assert.equal(
    resolveMeshSessionControlTimeoutMs({ type: 'machine/acp-capabilities-refresh', readModelOptions: true }),
    1_610_000
  );
  assert.equal(
    resolveMeshSessionControlTimeoutMs({ type: 'machine/acp-binary-install', agentType: 'codex' }),
    300_000
  );
  assert.equal(
    resolveMeshSessionControlTimeoutMs({ type: 'machine/acp-authenticate', agentType: 'claude' }),
    300_000
  );
  assert.equal(
    resolveMeshSessionControlTimeoutMs({ type: 'session/file-send-local' }),
    120_000
  );
  assert.equal(
    resolveMeshSessionControlTimeoutMs({ type: 'machine/provider-rate-limits-refresh' }),
    60_000
  );
  assert.equal(
    resolveMeshSessionControlTimeoutMs({
      type: 'session/history-subscription',
      subscription: { action: 'open' },
    }),
    60_000
  );
  assert.equal(
    resolveMeshSessionControlTimeoutMs({
      type: 'session/history-subscription',
      subscription: { action: 'close' },
    }),
    30_000
  );
  assert.equal(
    resolveMeshSessionControlTimeoutMs({ type: 'machine/acp-binary-status', includeRuntimeUpdate: true }),
    30_000
  );

  // Verify `machine/acp-binary-status` (includeRuntimeUpdate) & `local-project/list-skills` (includeDisplayNames)
  // pass verbatim over the Web Bridge -> Local CLI adapter seam.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-web-t13-'));
  const seenSessionControl: Record<string, unknown>[] = [];
  const seenProjectControl: Record<string, unknown>[] = [];
  const node = new LodyNestMeshNode({
    dataDir: path.join(tmpDir, 'node-t13'),
    localHostAdapter: {
      ...createFakeCliAdapter({
        machineId: 'mach-t13',
        workspaces: [{ workspaceId: 'lw_t13', name: 'T13 WS', slug: 't13' }],
        sessionsByWs: {},
      }),
      async sendRawSessionControl(request, onResponse) {
        seenSessionControl.push(request);
        const reply = {
          type: 'machine/acp-binary-status_response',
          machineId: 'mach-t13',
          agentType: request.agentType,
          success: true,
          status: 'installed',
          version: '1.2.0',
          ...(request.includeRuntimeUpdate
            ? { runtimeUpdate: { targetVersion: '1.3.0', phase: 'available' } }
            : {}),
        };
        onResponse?.(reply);
        return { ok: true, responses: [reply] };
      },
      async sendRawLocalProjectControl(request) {
        seenProjectControl.push(request);
        return {
          ok: true,
          type: request.type,
          result: {
            skills: [
              {
                id: 'skill-1',
                name: 'review',
                ...(request.includeDisplayNames ? { displayName: '代码审查' } : {}),
                scope: 'project',
              },
            ],
          },
        };
      },
    },
  });

  try {
    await node.createNetwork({ mode: 'personal', port: 0, listenHost: '127.0.0.1' });
    const client = node.webBridgeServer!.attachInProcessClient(() => {});
    try {
      const statusRes = (await client.invoke('sessionControl.send', [
        {
          requestId: 'req-bin-1',
          message: {
            type: 'machine/acp-binary-status',
            machineId: 'mach-t13',
            workspaceId: 'lw_t13',
            agentType: 'codex',
            includeRuntimeUpdate: true,
          },
        },
      ])) as { ok: boolean; responses: Array<Record<string, unknown>> };
      assert.equal(statusRes.ok, true);
      assert.equal(seenSessionControl[0]?.includeRuntimeUpdate, true);
      assert.deepEqual(statusRes.responses[0]?.runtimeUpdate, {
        targetVersion: '1.3.0',
        phase: 'available',
      });

      const skillsRes = (await client.invoke('localProjects.control', [
        {
          type: 'local-project/list-skills',
          machineId: 'mach-t13',
          workspaceId: 'lw_t13',
          localProjectId: 'proj-1',
          skillDirs: ['.agents/skills'],
          includeDisplayNames: true,
        },
      ])) as { ok: boolean; result: { skills: Array<{ name: string; displayName?: string }> } };
      assert.equal(skillsRes.ok, true);
      assert.equal(seenProjectControl[0]?.includeDisplayNames, true);
      assert.equal(skillsRes.result.skills[0]?.displayName, '代码审查');
    } finally {
      client.dispose();
    }
  } finally {
    await node.stop();
    node.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('T14: Upstream local-agent disabled IPC, local_agent_disabled error mapping, and file/download-chunk RPC pass-through', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-web-t14-'));
  const seenRpc: Record<string, unknown>[] = [];
  const node = new LodyNestMeshNode({
    dataDir: path.join(tmpDir, 'node-t14'),
    localHostAdapter: {
      ...createFakeCliAdapter({
        machineId: 'mach-t14',
        workspaces: [{ workspaceId: 'lw_t14', name: 'T14 WS', slug: 't14' }],
        sessionsByWs: {},
      }),
      async sendRawLocalProjectControl(request) {
        return {
          ok: false,
          type: request.type,
          error: 'local_agent_disabled',
          message: 'The local agent is turned off.',
        };
      },
      async sendRawMachineRpc(request) {
        seenRpc.push(request);
        if (request.method === 'file/download-chunk') {
          return {
            status: 'ok',
            offset: 0,
            sizeBytes: 4,
            revision: 'rev-1',
            data: Buffer.from('test').toString('base64'),
          };
        }
        return { status: 'ok' };
      },
    },
  });

  try {
    await node.createNetwork({ mode: 'personal', port: 0, listenHost: '127.0.0.1' });
    const client = node.webBridgeServer!.attachInProcessClient(() => {});
    try {
      assert.equal(await client.invoke('cli.getDisabledLocalMachineId'), null);
      const cutover = (await client.invoke('app.getAppServerCutoverSwitch')) as { enabled: boolean };
      assert.equal(cutover.enabled, false);
      const bridgeStatus = (await client.invoke('app.getAppServerBridgeStatus')) as { active: boolean };
      assert.equal(bridgeStatus.active, false);
      await assert.rejects(() => client.invoke('syncLogs.export'), /disabled in LodyNest Web/i);

      await assert.rejects(
        () => client.invoke('localProjects.listFiles', ['lw_t14', 'proj-1']),
        /cli_not_running/
      );
      await assert.rejects(
        () => client.invoke('localProjects.listDir', ['lw_t14', 'proj-1', 'src']),
        /cli_not_running/
      );
      await assert.rejects(
        () => client.invoke('localProjects.listSessionWorktreeFiles', ['org/repo', 'sess_1']),
        /cli_not_running/
      );

      const chunk = (await client.invoke('machineRpc.send', [
        {
          workspaceId: 'lw_t14',
          machineId: 'mach-t14',
          method: 'file/download-chunk',
          params: { sessionId: 'sess_1', path: 'large.pdf', offset: 0 },
        },
      ])) as { status: string; sizeBytes: number };
      assert.equal(chunk.status, 'ok');
      assert.equal(chunk.sizeBytes, 4);
      assert.equal(seenRpc[0]?.method, 'file/download-chunk');
    } finally {
      client.dispose();
    }
  } finally {
    await node.stop();
    node.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
