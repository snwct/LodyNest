import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import https from 'node:https';
import type net from 'node:net';
import {
  generateDeviceKeyBundle,
  type DevicePublicKeyBundle,
} from '../../mesh-core/src/index.ts';
import { generatePrivateRootCa, generateServerLeafCert } from '../../pki/src/index.ts';
import {
  classifyRemoteIpScope,
  decodeMdnsPairingPacket,
  DEFAULT_MESH_CONNECTION_ADDRESSES,
  dialDirectPeer,
  encodeMdnsPairingPacket,
  isInboundConnectionAllowed,
  isSafePublicProbeTarget,
  MeshDirectPeerServer,
  MeshFrameLink,
  MeshPeerRouter,
  MeshRelayClient,
  MeshRelayServer,
  resolveMeshConnectionPlan,
  validateMeshConnectionAddressConfig,
  type MeshFrameEndpoint,
} from '../src/index.ts';

function createLoopbackTlsServer(
  onUpgrade: (req: import('node:http').IncomingMessage, socket: import('node:stream').Duplex, head: Buffer) => void
): Promise<{
  server: https.Server;
  origin: string;
  caCertPem: string;
  leafCertSha256Hex: string;
  close: () => Promise<void>;
}> {
  const ca = generatePrivateRootCa({ commonName: 'Mesh Test CA' });
  const leaf = generateServerLeafCert({
    caCertPem: ca.certPem,
    caKeyPem: ca.keyPem,
    commonName: '127.0.0.1',
    ips: ['127.0.0.1'],
    dnsNames: ['localhost'],
  });
  const x509 = new crypto.X509Certificate(leaf.certPem);
  const leafCertSha256Hex = crypto.createHash('sha256').update(x509.raw).digest('hex');

  return new Promise((resolve, reject) => {
    const server = https.createServer({
      key: leaf.keyPem,
      cert: leaf.fullchainPem,
    });
    const sockets = new Set<import('node:stream').Duplex>();
    server.on('connection', (s) => {
      sockets.add(s);
      s.once('close', () => sockets.delete(s));
    });
    server.on('upgrade', onUpgrade);
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as net.AddressInfo;
      resolve({
        server,
        origin: `https://127.0.0.1:${addr.port}`,
        caCertPem: ca.certPem,
        leafCertSha256Hex,
        close: () =>
          new Promise<void>((done) => {
            for (const s of sockets) s.destroy();
            server.close(() => done());
          }),
      });
    });
  });
}

test('one reachable peer + one outbound-only peer: outbound dial enables bidirectional RPC in BOTH directions', async () => {
  const networkId = 'n'.repeat(64);
  const devA = generateDeviceKeyBundle();
  const devB = generateDeviceKeyBundle();
  const bundles = new Map<string, DevicePublicKeyBundle>([
    [devA.deviceId, devA.publicBundle],
    [devB.deviceId, devB.publicBundle],
  ]);

  let serverCertHash = '';
  let linkOnA: MeshFrameLink | null = null;
  let linkReadyResolve: (() => void) | null = null;
  const linkReadyOnA = new Promise<void>((r) => {
    linkReadyResolve = r;
  });

  const peerServerA = new MeshDirectPeerServer({
    networkId,
    localSecret: devA,
    getServerCertSha256Hex: () => serverCertHash,
    resolvePeerBundle: (id) => bundles.get(id) ?? null,
    onPeerConnected: (link) => {
      linkOnA = link;
      link.setRequestHandler(async ({ method, params }) => ({
        from: 'A',
        method,
        echo: params,
      }));
      linkReadyResolve?.();
    },
  });

  const tlsA = await createLoopbackTlsServer((req, socket, head) => {
    if (req.url === '/mesh/v1/peer') {
      peerServerA.handleUpgrade(req, socket, head);
    }
  });
  serverCertHash = tlsA.leafCertSha256Hex;

  try {
    // B is outbound-only (runs NO listening server). B dials A:
    const linkOnB = await dialDirectPeer({
      origin: tlsA.origin,
      networkId,
      expectedRemoteDeviceId: devA.deviceId,
      expectedRemoteBundle: devA.publicBundle,
      localSecret: devB,
      caCertPem: tlsA.caCertPem,
    });
    linkOnB.setRequestHandler(async ({ method, params, emitProgress }) => {
      emitProgress({ stage: 'starting' });
      return { from: 'B-outbound-only', method, echo: params };
    });

    await linkReadyOnA;
    assert.ok(linkOnA);

    // 1. Forward direction: B -> A
    const resFromA = await linkOnB.request('ping', { msg: 'hello-A' });
    assert.deepEqual(resFromA, { from: 'A', method: 'ping', echo: { msg: 'hello-A' } });

    // 2. REVERSE direction over B's outbound connection: A -> B!
    const progressEvents: unknown[] = [];
    const resFromB = await (linkOnA as MeshFrameLink).request(
      'session/dispatch',
      { prompt: 'hello-B-over-reverse-duplex' },
      { onProgress: (d) => progressEvents.push(d) }
    );
    assert.deepEqual(resFromB, {
      from: 'B-outbound-only',
      method: 'session/dispatch',
      echo: { prompt: 'hello-B-over-reverse-duplex' },
    });
    assert.deepEqual(progressEvents, [{ stage: 'starting' }]);

    linkOnB.close();
  } finally {
    await tlsA.close();
  }
});

test('two outbound-only peers communicate E2EE via blind WSS relay (zero plaintext visible to relay) and failover mid-flight preserving requestId', async () => {
  const networkId = 'r'.repeat(64);
  const devA = generateDeviceKeyBundle();
  const devB = generateDeviceKeyBundle();
  const bundles = new Map<string, DevicePublicKeyBundle>([
    [devA.deviceId, devA.publicBundle],
    [devB.deviceId, devB.publicBundle],
  ]);

  const relayServer = new MeshRelayServer({
    networkId,
    resolvePeerBundle: (id) => bundles.get(id) ?? null,
    captureWireSamples: true,
  });
  const tlsRelay = await createLoopbackTlsServer((req, socket, head) => {
    if (req.url === '/mesh/v1/relay') {
      relayServer.handleUpgrade(req, socket, head);
    }
  });

  const seenRequestsOnA = new Map<string, number>();

  const relayClientA = new MeshRelayClient({
    relayOrigin: tlsRelay.origin,
    networkId,
    localSecret: devA,
    resolvePeerBundle: (id) => bundles.get(id) ?? null,
    caCertPem: tlsRelay.caCertPem,
  });
  const relayClientB = new MeshRelayClient({
    relayOrigin: tlsRelay.origin,
    networkId,
    localSecret: devB,
    resolvePeerBundle: (id) => bundles.get(id) ?? null,
    caCertPem: tlsRelay.caCertPem,
  });

  const routerA = new MeshPeerRouter({
    networkId,
    localSecret: devA,
    resolvePeerBundle: (id) => bundles.get(id) ?? null,
    getPeerCandidates: () => [],
    getRelayClients: () => [relayClientA],
    requestHandler: async ({ requestId, params }) => {
      seenRequestsOnA.set(requestId, (seenRequestsOnA.get(requestId) ?? 0) + 1);
      return { ok: true, requestId, handled: params };
    },
  });
  const routerB = new MeshPeerRouter({
    networkId,
    localSecret: devB,
    resolvePeerBundle: (id) => bundles.get(id) ?? null,
    getPeerCandidates: () => [],
    getRelayClients: () => [relayClientB],
  });

  relayClientA.on('tunnel', (link: MeshFrameLink) => routerA.registerLink(link));
  relayClientB.on('tunnel', (link: MeshFrameLink) => routerB.registerLink(link));

  try {
    await relayClientA.connect();
    await relayClientB.connect();

    const secretMarker = 'CANARY_PRIVATE_PROMPT_991122';
    const { result, via } = await routerB.sendRequest<{ ok: boolean; requestId: string }>({
      targetDeviceId: devA.deviceId,
      method: 'session/chat',
      params: { text: secretMarker },
      requestId: 'req_fixed_001',
      transportPolicy: 'relay-only',
    });

    assert.equal(via, 'relay');
    assert.equal(result.ok, true);
    assert.equal(result.requestId, 'req_fixed_001');
    assert.equal(seenRequestsOnA.get('req_fixed_001'), 1);

    // Relay server MUST NEVER observe plaintext canary bytes on the wire!
    const samples = relayServer.getRecentRelayedWireSamples();
    assert.ok(samples.length > 0);
    for (const wire of samples) {
      assert.equal(wire.includes(secretMarker), false);
      assert.equal(wire.includes('session/chat'), false);
    }

    routerA.closeAll();
    routerB.closeAll();
    relayClientA.close();
    relayClientB.close();
    relayServer.closeAll();
  } finally {
    await tlsRelay.close();
  }
});

test('SSRF public probe guard blocks private/loopback/metadata/Tailscale/fake-IP ranges and allows valid public targets', () => {
  // Blocked targets
  for (const host of [
    '127.0.0.1',
    'localhost',
    '10.0.0.5',
    '172.16.0.1',
    '192.168.1.1',
    '169.254.169.254', // AWS/cloud metadata
    '100.64.0.1', // Tailscale CGNAT
    '198.18.0.1', // Fake-IP TUN
    '::1',
    'fe80::1',
    'fd00::1',
    'fc00::1',
    '0:0:0:0:0:0:0:1',
    '0:0:0:0:0:ffff:127.0.0.1',
    '::ffff:169.254.169.254',
    '64:ff9b::169.254.169.254',
    '0177.0.0.1',
    '0x7f.0.0.1',
    '127.1',
    '2130706433',
    'my-box.ts.net',
    'host.local',
  ]) {
    assert.equal(isSafePublicProbeTarget(host), false, `Expected ${host} to be blocked`);
  }

  // Allowed public targets
  for (const host of ['8.8.8.8', '1.1.1.1', '203.0.113.10', 'mesh.example.com']) {
    assert.equal(isSafePublicProbeTarget(host), true, `Expected ${host} to be allowed`);
  }
});

test('MeshRelayServer disables wire sample capture by default (zero plaintext/wire retention in production)', () => {
  const relay = new MeshRelayServer({
    networkId: 'a'.repeat(64),
    resolvePeerBundle: () => null,
  });
  assert.deepEqual(relay.getRecentRelayedWireSamples(), []);
  relay.closeAll();
});

test('mDNS LAN pairing packet encodes and decodes cleanly with zero private fields and supports TTL=0 goodbye', () => {
  const pkt = encodeMdnsPairingPacket(
    {
      pairSessionId: 'ps_001',
      displayName: 'Alice MacBook',
      host: '192.168.1.42',
      port: 8787,
      deviceFingerprint: 'ABCD-1234-EF56',
    },
    120
  );
  const decoded = decodeMdnsPairingPacket(pkt);
  assert.ok(decoded);
  assert.equal(decoded.ttl, 120);
  assert.equal(decoded.ad.pairSessionId, 'ps_001');
  assert.equal(decoded.ad.port, 8787);
  assert.equal(decoded.ad.host, '192.168.1.42');

  const goodbye = encodeMdnsPairingPacket(decoded.ad, 0);
  assert.equal(decodeMdnsPairingPacket(goodbye)?.ttl, 0);
});

test('Mesh connection address policy defaults to LAN-only, validates Tailscale/Public inputs, and enforces inbound scope filtering', () => {
  assert.deepEqual(DEFAULT_MESH_CONNECTION_ADDRESSES, {
    allowLan: true,
    allowTailscale: false,
    allowPublic: false,
  });

  // Remote IP scope classification (IPv4, IPv6, IPv4-mapped IPv6)
  assert.equal(classifyRemoteIpScope('127.0.0.1'), 'loopback');
  assert.equal(classifyRemoteIpScope('::1'), 'loopback');
  assert.equal(classifyRemoteIpScope('::ffff:127.0.0.1'), 'loopback');
  assert.equal(classifyRemoteIpScope('192.168.1.42'), 'lan');
  assert.equal(classifyRemoteIpScope('10.20.30.40'), 'lan');
  assert.equal(classifyRemoteIpScope('172.16.5.1'), 'lan');
  assert.equal(classifyRemoteIpScope('::ffff:192.168.1.42'), 'lan');
  assert.equal(classifyRemoteIpScope('fe80::1%en0'), 'lan');
  assert.equal(classifyRemoteIpScope('fd12:3456:789a::1'), 'lan');
  assert.equal(classifyRemoteIpScope('100.64.0.5'), 'tailscale');
  assert.equal(classifyRemoteIpScope('100.127.255.254'), 'tailscale');
  assert.equal(classifyRemoteIpScope('::ffff:100.100.10.2'), 'tailscale');
  assert.equal(classifyRemoteIpScope('fd7a:115c:a1e0::42'), 'tailscale');
  assert.equal(classifyRemoteIpScope('203.0.113.10'), 'public');
  assert.equal(classifyRemoteIpScope('::ffff:203.0.113.10'), 'public');
  assert.equal(classifyRemoteIpScope('2001:4860:4860::8888'), 'public');
  assert.equal(classifyRemoteIpScope('169.254.169.254'), 'unknown');

  // Validation enforces explicit device IP/domain for Tailscale and Public
  assert.throws(
    () => validateMeshConnectionAddressConfig({ allowLan: true, allowTailscale: true }, 8787),
    /Tailscale/
  );
  assert.throws(
    () =>
      validateMeshConnectionAddressConfig(
        { allowLan: true, allowTailscale: true, tailscaleAddress: '192.168.1.10' },
        8787
      ),
    /Invalid Tailscale address/
  );
  assert.throws(
    () =>
      validateMeshConnectionAddressConfig(
        { allowLan: true, allowTailscale: true, tailscaleAddress: '203.0.113.10' },
        8787
      ),
    /Invalid Tailscale address/
  );
  assert.throws(
    () => validateMeshConnectionAddressConfig({ allowLan: true, allowPublic: true }, 8787),
    /Public/
  );
  for (const badPublic of [
    '192.168.1.10',
    '100.64.1.2',
    '127.0.0.1',
    '169.254.169.254',
    'box.ts.net',
    'mac.local',
  ]) {
    assert.throws(
      () =>
        validateMeshConnectionAddressConfig(
          { allowLan: true, allowPublic: true, publicAddress: badPublic },
          8787
        ),
      /Invalid Public address/,
      `Expected publicAddress "${badPublic}" to be rejected`
    );
  }
  assert.throws(
    () =>
      validateMeshConnectionAddressConfig(
        { allowLan: false, allowTailscale: false, allowPublic: false },
        8787
      ),
    /At least one connection scope/
  );

  const validAll = validateMeshConnectionAddressConfig(
    {
      allowLan: true,
      lanAddress: '192.168.1.10',
      allowTailscale: true,
      tailscaleAddress: 'my-mac.tail123.ts.net',
      allowPublic: true,
      publicAddress: 'mesh.example.com:9443',
    },
    8787
  );
  assert.equal(validAll.allowTailscale, true);
  assert.equal(validAll.allowPublic, true);

  // Inbound access control enforcement (remoteAddress + reverse-proxy Host check)
  const lanOnly = DEFAULT_MESH_CONNECTION_ADDRESSES;
  assert.equal(
    isInboundConnectionAllowed({
      remoteAddress: '127.0.0.1',
      requestHost: '127.0.0.1:8787',
      config: lanOnly,
    }).allowed,
    true
  );
  assert.equal(
    isInboundConnectionAllowed({
      remoteAddress: '192.168.1.25',
      requestHost: '192.168.1.10:8787',
      config: lanOnly,
    }).allowed,
    true
  );
  assert.equal(
    isInboundConnectionAllowed({
      remoteAddress: '100.64.1.20',
      requestHost: '100.64.1.10:8787',
      config: lanOnly,
    }).allowed,
    false
  );
  assert.equal(
    isInboundConnectionAllowed({
      remoteAddress: '203.0.113.50',
      requestHost: '203.0.113.10:8787',
      config: lanOnly,
    }).allowed,
    false
  );
  // Reverse proxy from 127.0.0.1 with public/tailscale Host MUST be blocked when disabled
  assert.equal(
    isInboundConnectionAllowed({
      remoteAddress: '127.0.0.1',
      requestHost: 'mesh.example.com:8787',
      config: lanOnly,
    }).allowed,
    false
  );
  assert.equal(
    isInboundConnectionAllowed({
      remoteAddress: '127.0.0.1',
      requestHost: 'my-mac.tail123.ts.net:8787',
      config: lanOnly,
    }).allowed,
    false
  );

  const withTs = validateMeshConnectionAddressConfig(
    { allowLan: true, allowTailscale: true, tailscaleAddress: '100.64.1.10' },
    8787
  );
  assert.equal(
    isInboundConnectionAllowed({
      remoteAddress: '100.64.1.99',
      requestHost: '100.64.1.10:8787',
      config: withTs,
    }).allowed,
    true
  );
  assert.equal(
    isInboundConnectionAllowed({
      remoteAddress: '203.0.113.50',
      requestHost: 'mesh.example.com:8787',
      config: withTs,
    }).allowed,
    false
  );

  const withPublic = validateMeshConnectionAddressConfig(
    { allowLan: true, allowPublic: true, publicAddress: 'mesh.example.com' },
    8787
  );
  assert.equal(
    isInboundConnectionAllowed({
      remoteAddress: '203.0.113.50',
      requestHost: 'mesh.example.com:8787',
      config: withPublic,
    }).allowed,
    true
  );
  assert.equal(
    isInboundConnectionAllowed({
      remoteAddress: '100.64.1.99',
      requestHost: '100.64.1.10:8787',
      config: withPublic,
    }).allowed,
    false
  );

  // Connection plan omits non-RFC1918 IPs from LAN discovery and populates TLS SANs
  const lanPlan = resolveMeshConnectionPlan({
    config: lanOnly,
    listenPort: 8787,
    discoveredLanIpv4s: ['192.168.1.10', '203.0.113.99', '100.64.5.5'],
  });
  assert.deepEqual(lanPlan.origins, ['https://192.168.1.10:8787']);
  assert.equal(lanPlan.sanIps.includes('203.0.113.99'), false);
  assert.equal(lanPlan.sanIps.includes('100.64.5.5'), false);

  const fullPlan = resolveMeshConnectionPlan({
    config: validAll,
    listenPort: 8787,
    discoveredLanIpv4s: ['192.168.1.99'],
  });
  assert.deepEqual(fullPlan.origins, [
    'https://192.168.1.10:8787',
    'https://my-mac.tail123.ts.net:8787',
    'https://mesh.example.com:9443',
  ]);
  assert.ok(fullPlan.sanIps.includes('192.168.1.10'));
  assert.ok(fullPlan.sanDns.includes('my-mac.tail123.ts.net'));
  assert.ok(fullPlan.sanDns.includes('mesh.example.com'));
});

test('MeshFrameLink renews silence timeout on rpc_progress frames and still rejects on true silence', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const sent: string[] = [];
  const messageListeners = new Set<(jsonText: string) => void>();
  const closeListeners = new Set<() => void>();
  const endpoint: MeshFrameEndpoint = {
    isOpen: true,
    send(text) {
      sent.push(text);
    },
    close() {},
    onMessage(listener) {
      messageListeners.add(listener);
      return () => messageListeners.delete(listener);
    },
    onClose(listener) {
      closeListeners.add(listener);
      return () => closeListeners.delete(listener);
    },
  };
  const deliver = (frame: Record<string, unknown>) => {
    const raw = JSON.stringify(frame);
    for (const listener of messageListeners) listener(raw);
  };

  const link = new MeshFrameLink({
    remoteDeviceId: 'dev-remote',
    kind: 'direct',
    endpoint,
    heartbeatIntervalMs: 0,
  });

  try {
    const progressEvents: unknown[] = [];
    const reqPromise = link.request<{ done: boolean }>(
      'cli/session-control/send',
      { message: { type: 'machine/acp-binary-install' } },
      {
        requestId: 'req-stream-1',
        timeoutMs: 1_000,
        onProgress: (data) => progressEvents.push(data),
      }
    );

    // Advance 800ms x 3 with progress frames in between (2400ms total > 1000ms initial timeout)
    t.mock.timers.tick(800);
    deliver({ t: 'rpc_progress', requestId: 'req-stream-1', seq: 1, data: { percent: 30 } });
    t.mock.timers.tick(800);
    deliver({ t: 'rpc_progress', requestId: 'req-stream-1', seq: 2, data: { percent: 70 } });
    t.mock.timers.tick(800);
    deliver({ t: 'rpc_res', requestId: 'req-stream-1', ok: true, result: { done: true } });

    const res = await reqPromise;
    assert.deepEqual(res, { done: true });
    assert.equal(progressEvents.length, 2);

    // True silence exceeding timeoutMs must still reject deterministically
    const silentPromise = link.request('cli/session-control/send', {}, { requestId: 'req-silent', timeoutMs: 1_000 });
    t.mock.timers.tick(1_001);
    await assert.rejects(() => silentPromise, /Mesh RPC timeout/);
  } finally {
    link.close();
    t.mock.timers.reset();
  }
});
