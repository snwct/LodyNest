import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import { stripTypeScriptTypes } from 'node:module';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  bcp47ToSupportedLanguage,
  normalizeSupportedLanguage,
  SUPPORTED_LANGUAGES,
} from '../../../../packages/shared/src/language.ts';
import {
  computeCertSpkiFingerprint,
  generatePrivateRootCa,
  generateServerLeafCert,
} from '../../../packages/pki/src/index.ts';
import {
  LOCAL_HOST_PROFILE_ID,
  upsertLocalHostProfile,
  type CloudProfile,
} from '../../../packages/cli/src/profiles.ts';
import { initServerState } from '../../../packages/server/src/index.ts';
import { startLocalRendererServer } from '../src/local-renderer-server.ts';
import { resolveLocalOnboardingWorkspaceContext } from '../src/local-onboarding-context.ts';
import { resolveLodyNestWorkspaceBrandName } from '../src/local-sidebar-brand-policy.ts';
import {
  insertLodyNestSettingsTabs,
  LODYNEST_MESH_TAB_ID,
  LODYNEST_MIGRATION_TAB_ID,
  transformUpstreamDesktopSettingsModal,
} from '../../web/src/selfhost-settings-tabs-policy.ts';
import {
  mergeLocalAndMeshWorkspaces,
  resolveNextActiveWorkspaceId,
} from '../src/local-platform-mesh-policy.ts';
import {
  DesktopMeshManager,
  readDesktopMeshPreferences,
  writeDesktopMeshPreferences,
} from '../src/mesh-manager.ts';
import { MESH_DEFAULT_PORT } from '../../../packages/mesh-core/src/index.ts';
import {
  buildDaemonInstallCommands,
  LODYNEST_SERVER_QUICKSTART_COMMAND,
  shouldShowLodyNestLocalInterconnectGuide,
} from '../../web/src/selfhost-daemon-installation.ts';
import {
  formatCompactFilePath,
  formatWebSessionTimestamp,
  isInvalidPasskeyRpIdInput,
  parseWebSessionUserAgent,
} from '../../web/src/selfhost-mesh-web-format.ts';
import {
  buildLodyNestAboutLinks,
  LODYNEST_DOCKER_URL,
  LODYNEST_ISSUES_URL,
  LODYNEST_RELEASES_URL,
  LODYNEST_REPO_URL,
  LODYNEST_SELFHOST_DOCS_URL,
  LODY_UPSTREAM_DISCORD_URL,
  LODY_UPSTREAM_LICENSE_URL,
  LODY_UPSTREAM_REPO_URL,
  resolveLodySiteLocalePrefix,
} from '../../web/src/selfhost-about-links.ts';
import {
  canUseNativeSystemFolderPicker,
  transformUpstreamAddLocalProjectDialog,
} from '../../web/src/selfhost-native-folder-picker-policy.ts';
import {
  parseValidMachineId,
  readLocalFileMachineId,
  readMachineIdFromDataDirSync,
  transformUpstreamCliService,
} from '../src/local-file-preview-policy.ts';
import {
  getDesktopMenuCopy,
  readPreferredSystemLanguagesArg,
  resolveDesktopLocale,
  serializePreferredSystemLanguagesArg,
} from '../src/desktop-i18n.ts';
import {
  injectServerSubmenuIntoTemplate,
  isApplicationMenuTemplate,
  SERVER_MENU_ID,
} from '../src/menu-injection.ts';
import {
  getDesktopConnectionStateSnapshot,
  renderCloudLoadFailureHtml,
  resolveDesktopLaunchContext,
  resolveDesktopProfileContext,
  resolveLocalEngineEntry,
  verifyElectronCertWithPinnedCa,
} from '../src/profile-bridge.ts';
import { sanitizeBundleSymlinks } from '../../../scripts/local-desktop-after-pack.mjs';

test('verifyElectronCertWithPinnedCa accepts valid pinned Leaf, rejects MITM/SAN mismatch, delegates other hosts', () => {
  const ca = generatePrivateRootCa({ commonName: 'LodyNest Desktop Test CA' });
  const caFp = computeCertSpkiFingerprint(ca.certPem);
  const leaf = generateServerLeafCert({
    caCertPem: ca.certPem,
    caKeyPem: ca.keyPem,
    commonName: '203.0.113.88',
    ips: ['203.0.113.88', '100.88.77.66'],
    dnsNames: ['hub.tail88.ts.net'],
  });

  const mitmCa = generatePrivateRootCa({ commonName: 'Evil MITM CA' });
  const mitmLeaf = generateServerLeafCert({
    caCertPem: mitmCa.certPem,
    caKeyPem: mitmCa.keyPem,
    commonName: '203.0.113.88',
    ips: ['203.0.113.88'],
  });

  const wrongSanLeaf = generateServerLeafCert({
    caCertPem: ca.certPem,
    caKeyPem: ca.keyPem,
    commonName: '198.51.100.1',
    ips: ['198.51.100.1'],
  });

  const profile: CloudProfile = {
    id: 'homelab',
    name: 'Homelab',
    publicOrigin: 'https://203.0.113.88:8443',
    tailscaleOrigin: 'https://100.88.77.66:8443',
    caFingerprintHex: caFp.hex,
    caFingerprintHuman: caFp.humanCode,
    caCertPath: '/tmp/unused-ca.crt',
    dataDir: '/tmp/unused/data',
    preferTailscale: false,
    connectedAt: new Date().toISOString(),
  };

  // 1. Valid Leaf on public IP -> 0 (accept)
  assert.equal(
    verifyElectronCertWithPinnedCa({
      hostname: '203.0.113.88',
      leafCertPem: leaf.certPem,
      profile,
      caCertPem: ca.certPem,
    }),
    0
  );

  // 2. Valid Leaf on Tailscale IP -> 0 (accept)
  assert.equal(
    verifyElectronCertWithPinnedCa({
      hostname: '100.88.77.66',
      leafCertPem: leaf.certPem,
      profile,
      caCertPem: ca.certPem,
    }),
    0
  );

  // 3. MITM cert for same IP -> -2 (hard reject)
  assert.equal(
    verifyElectronCertWithPinnedCa({
      hostname: '203.0.113.88',
      leafCertPem: mitmLeaf.certPem,
      profile,
      caCertPem: ca.certPem,
    }),
    -2
  );

  // 4. Valid CA but wrong SAN IP -> -2 (hard reject)
  assert.equal(
    verifyElectronCertWithPinnedCa({
      hostname: '203.0.113.88',
      leafCertPem: wrongSanLeaf.certPem,
      profile,
      caCertPem: ca.certPem,
    }),
    -2
  );

  // 5. Unrelated third-party host -> -3 (delegate to Chromium OS trust store)
  assert.equal(
    verifyElectronCertWithPinnedCa({
      hostname: 'github.com',
      leafCertPem: mitmLeaf.certPem,
      profile,
      caCertPem: ca.certPem,
    }),
    -3
  );
});

test('resolveDesktopProfileContext isolates userData dir and populates single-origin runtime env', () => {
  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-desktop-home-'));
  try {
    const ca = generatePrivateRootCa({ commonName: 'Desktop Context CA' });
    const caFp = computeCertSpkiFingerprint(ca.certPem);
    const profDir = path.join(homeDir, 'profiles', 'vps-1');
    fs.mkdirSync(profDir, { recursive: true });
    const caPath = path.join(profDir, 'ca.crt');
    fs.writeFileSync(caPath, ca.certPem, 'utf8');

    const store = {
      version: 1,
      activeProfileId: 'vps-1',
      profiles: [
        {
          id: 'vps-1',
          name: 'VPS 1',
          publicOrigin: 'https://203.0.113.10:8443',
          caFingerprintHex: caFp.hex,
          caFingerprintHuman: caFp.humanCode,
          caCertPath: caPath,
          dataDir: path.join(profDir, 'lody-data'),
          preferTailscale: false,
          connectedAt: new Date().toISOString(),
        },
      ],
    };
    fs.writeFileSync(path.join(homeDir, 'profiles.json'), JSON.stringify(store));

    const ctx = resolveDesktopProfileContext({ homeDir });
    assert.ok(ctx);
    assert.equal(ctx.targetOrigin, 'https://203.0.113.10:8443');
    assert.equal(ctx.targetHostname, '203.0.113.10');
    assert.equal(ctx.electronUserDataDir, path.join(profDir, 'electron-user-data'));
    assert.equal(ctx.runtimeEnv.NODE_EXTRA_CA_CERTS, caPath);
    assert.equal(ctx.runtimeEnv.VITE_CONVEX_URL, 'https://203.0.113.10:8443');
    assert.equal(ctx.runtimeEnv.VITE_LODY_PLATFORM, 'cloud');

    // Explicit --local launches serverless local mode with isolated local userData dir
    const localCtx = resolveDesktopLaunchContext({ homeDir, forceLocal: true });
    assert.equal(localCtx.mode, 'local');
    assert.equal(localCtx.electronUserDataDir, path.join(homeDir, 'local', 'electron-user-data'));
    assert.equal(localCtx.runtimeEnv.LODY_PLATFORM, 'local');
    assert.equal(localCtx.runtimeEnv.VITE_LODY_PLATFORM, 'local');
    assert.equal(localCtx.runtimeEnv.NODE_EXTRA_CA_CERTS, undefined);

    const snapshot = getDesktopConnectionStateSnapshot(homeDir);
    assert.equal(snapshot.mode, 'cloud');
    assert.equal(snapshot.profiles.length, 1);
  } finally {
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
});

test('resolveDesktopLaunchContext defaults to seamless Local (serverless) mode when no server is configured', () => {
  const emptyHome = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-desktop-local-'));
  try {
    const ctx = resolveDesktopLaunchContext({ homeDir: emptyHome });
    assert.equal(ctx.mode, 'local');
    assert.equal(ctx.profile, null);
    assert.equal(ctx.electronUserDataDir, path.join(emptyHome, 'local', 'electron-user-data'));
    assert.equal(ctx.runtimeEnv.LODY_PLATFORM, 'local');
    assert.equal(ctx.runtimeEnv.VITE_LODY_PLATFORM, 'local');

    const snapshot = getDesktopConnectionStateSnapshot(emptyHome);
    assert.equal(snapshot.mode, 'local');
    assert.equal(snapshot.activeProfileId, null);
    assert.deepEqual(snapshot.profiles, []);
  } finally {
    fs.rmSync(emptyHome, { recursive: true, force: true });
  }
});

test('sanitizeBundleSymlinks preserves valid internal framework symlinks and fixes external/dangling/unpacked symlinks', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-bundle-symlink-'));
  try {
    const outsideFile = path.join(root, 'outside.txt');
    fs.writeFileSync(outsideFile, 'external-payload', 'utf8');

    const appPath = path.join(root, 'LodyNest Local.app');
    const fwVersionDir = path.join(appPath, 'Contents', 'Frameworks', 'Sparkle.framework', 'Versions', 'B');
    const unpackedDir = path.join(appPath, 'Contents', 'Resources', 'app.asar.unpacked', 'node_modules');
    fs.mkdirSync(fwVersionDir, { recursive: true });
    fs.mkdirSync(unpackedDir, { recursive: true });
    fs.writeFileSync(path.join(fwVersionDir, 'Sparkle'), 'binary', 'utf8');

    // 1. Valid internal framework symlink -> must be preserved
    const internalLink = path.join(appPath, 'Contents', 'Frameworks', 'Sparkle.framework', 'Versions', 'Current');
    fs.symlinkSync('B', internalLink);

    // 2. External symlink inside Frameworks -> must be materialized
    const externalLink = path.join(appPath, 'Contents', 'Frameworks', 'escaped.txt');
    fs.symlinkSync(outsideFile, externalLink);

    // 3. Dangling symlink -> must be removed
    const danglingLink = path.join(appPath, 'Contents', 'Resources', 'broken-link');
    fs.symlinkSync(path.join(root, 'does-not-exist'), danglingLink);

    // 4. Symlink inside app.asar.unpacked -> must be dereferenced
    const unpackedLink = path.join(unpackedDir, 'linked.txt');
    fs.symlinkSync(outsideFile, unpackedLink);

    const stats = sanitizeBundleSymlinks({ appPath });
    assert.equal(stats.preserved, 1);
    assert.equal(stats.fixed.length, 3);

    assert.equal(fs.lstatSync(internalLink).isSymbolicLink(), true);
    assert.equal(fs.lstatSync(externalLink).isSymbolicLink(), false);
    assert.equal(fs.readFileSync(externalLink, 'utf8'), 'external-payload');
    assert.equal(fs.existsSync(danglingLink), false);
    assert.equal(fs.lstatSync(unpackedLink).isSymbolicLink(), false);
    assert.equal(fs.readFileSync(unpackedLink, 'utf8'), 'external-payload');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('startLocalRendererServer never serves SPA HTML on API routes and returns JSON null for Better Auth get-session', async () => {
  const webDist = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-local-renderer-'));
  let server: { origin: string; close: () => Promise<void> } | null = null;
  try {
    fs.mkdirSync(path.join(webDist, 'assets'), { recursive: true });
    fs.writeFileSync(path.join(webDist, 'index.html'), '<!doctype html><html><body>SPA</body></html>', 'utf8');
    fs.writeFileSync(path.join(webDist, 'assets', 'app.js'), 'console.log("ok");', 'utf8');

    server = await startLocalRendererServer(webDist);

    // 1. Better Auth get-session must return 200 JSON null (never index.html)
    const sessionRes = await fetch(`${server.origin}/api/auth/get-session`);
    assert.equal(sessionRes.status, 200);
    assert.match(sessionRes.headers.get('content-type') ?? '', /^application\/json/);
    assert.equal(await sessionRes.json(), null);

    // 2. Time sync endpoint returns valid JSON with numeric serverTime
    const timeRes = await fetch(`${server.origin}/api/time`);
    assert.equal(timeRes.status, 200);
    const timeBody = (await timeRes.json()) as { serverTime?: unknown };
    assert.equal(typeof timeBody.serverTime, 'number');

    // 3. Other backend paths return structured JSON 404 (never index.html)
    for (const apiPath of ['/api/query', '/ds/stream', '/bootstrap', '/files/abc']) {
      const res = await fetch(`${server.origin}${apiPath}`);
      assert.equal(res.status, 404, `expected 404 for ${apiPath}`);
      assert.match(res.headers.get('content-type') ?? '', /^application\/json/);
      const body = (await res.json()) as { error?: string };
      assert.equal(body.error, 'no_server_connected');
    }

    // 4. /runtime-env.js returns JS bound to the loopback origin
    const envRes = await fetch(`${server.origin}/runtime-env.js`);
    assert.equal(envRes.status, 200);
    assert.match(envRes.headers.get('content-type') ?? '', /^application\/javascript/);
    const envJs = await envRes.text();
    assert.ok(envJs.includes(server.origin));

    // 5. Static assets and SPA deep routes work normally
    const assetRes = await fetch(`${server.origin}/assets/app.js`);
    assert.equal(assetRes.status, 200);
    assert.equal(await assetRes.text(), 'console.log("ok");');

    const loginRes = await fetch(`${server.origin}/login`);
    assert.equal(loginRes.status, 200);
    assert.match(loginRes.headers.get('content-type') ?? '', /^text\/html/);
    assert.ok((await loginRes.text()).includes('SPA'));

    // 6. Malformed URI encoding returns 400 JSON instead of crashing
    const malformedRes = await new Promise<number>((resolve, reject) => {
      const parsed = new URL(server!.origin);
      const req = http.request(
        { hostname: parsed.hostname, port: parsed.port, path: '/%E0%A4%A', method: 'GET' },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        }
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(malformedRes, 400);

    // 7. WebSocket upgrades are rejected cleanly with 404
    const upgradeLine = await new Promise<string>((resolve, reject) => {
      const parsed = new URL(server!.origin);
      const sock = net.connect(Number(parsed.port), parsed.hostname, () => {
        sock.write(
          'GET /api/1.33.1/sync HTTP/1.1\r\n' +
            `Host: ${parsed.host}\r\n` +
            'Upgrade: websocket\r\n' +
            'Connection: Upgrade\r\n' +
            'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n' +
            'Sec-WebSocket-Version: 13\r\n\r\n'
        );
      });
      let data = '';
      sock.on('data', (chunk) => {
        data += chunk.toString('utf8');
      });
      sock.on('end', () => resolve(data.split('\r\n')[0] ?? ''));
      sock.on('error', reject);
    });
    assert.equal(upgradeLine, 'HTTP/1.1 404 Not Found');
  } finally {
    if (server) await server.close();
    fs.rmSync(webDist, { recursive: true, force: true });
  }
});

test('resolveLocalEngineEntry detects bundled local-engine.js and reports localRuntimeAvailable', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-local-engine-'));
  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-local-state-'));
  try {
    assert.equal(resolveLocalEngineEntry([tmpDir]), null);

    const enginePath = path.join(tmpDir, 'local-engine.js');
    fs.writeFileSync(enginePath, '// bundled local engine\n', 'utf8');
    assert.equal(resolveLocalEngineEntry([tmpDir]), enginePath);

    const snapshot = getDesktopConnectionStateSnapshot(homeDir, { localRuntimeAvailable: true });
    assert.equal(snapshot.mode, 'local');
    assert.equal(snapshot.localRuntimeAvailable, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
});

test('renderCloudLoadFailureHtml escapes untrusted inputs and exposes one-click Local Mode fallback', () => {
  const htmlWithLocal = renderCloudLoadFailureHtml({
    serverName: 'Homelab <script>alert(1)</script>',
    targetOrigin: 'https://203.0.113.10:8443/</script>',
    errorDescription: 'ERR_CONNECTION_REFUSED (-102)',
    localRuntimeAvailable: true,
  });
  assert.ok(htmlWithLocal.includes('Homelab &lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(htmlWithLocal.includes('Use Local Mode (No Server)'));
  assert.ok(htmlWithLocal.includes('Retry connection'));
  assert.ok(!htmlWithLocal.includes('203.0.113.10:8443/</script>'));

  const htmlWithoutLocal = renderCloudLoadFailureHtml({
    serverName: 'Homelab',
    targetOrigin: 'https://203.0.113.10:8443',
    errorDescription: 'ERR_CONNECTION_REFUSED (-102)',
    localRuntimeAvailable: false,
  });
  assert.ok(!htmlWithoutLocal.includes('Use Local Mode (No Server)'));
});

test('injectServerSubmenuIntoTemplate injects Server menu into macOS/Linux app menus and ignores context menus', () => {
  const contextMenu = [{ label: 'Copy' }, { label: 'Paste' }];
  assert.equal(isApplicationMenuTemplate(contextMenu), false);

  const macTemplate = [
    {
      label: 'LodyNest',
      submenu: [
        { label: 'About LodyNest' },
        { type: 'separator' as const },
        { label: 'Settings…' },
        { label: 'Check for Updates' },
        { type: 'separator' as const },
        { role: 'services' as const },
        { type: 'separator' as const },
        { role: 'quit' as const },
      ],
    },
    { label: 'File', submenu: [{ label: 'Open Project' }] },
    { label: 'Edit', submenu: [{ role: 'copy' as const }] },
    { label: 'Help', role: 'help' as const, submenu: [{ label: 'Docs' }] },
  ];
  assert.equal(isApplicationMenuTemplate(macTemplate), true);

  const serverItems = [
    { label: 'Local Mode (No Server)', type: 'radio' as const, checked: true },
    { label: 'Connect a Server…' },
  ];

  const macInjected = injectServerSubmenuIntoTemplate(macTemplate, serverItems, 'darwin');
  const macAppSubmenu = macInjected[0]!.submenu as Array<{ id?: string; role?: string }>;
  const serverIdx = macAppSubmenu.findIndex((item) => item.id === SERVER_MENU_ID);
  const servicesIdx = macAppSubmenu.findIndex((item) => item.role === 'services');
  assert.ok(serverIdx > 0, 'expected Server menu injected into macOS app submenu');
  assert.ok(serverIdx < servicesIdx, 'expected Server menu placed before Services');

  const linuxTemplate = [
    {
      label: 'File',
      submenu: [
        { label: 'Open Project' },
        { type: 'separator' as const },
        { label: 'Settings…' },
        { type: 'separator' as const },
        { role: 'quit' as const },
      ],
    },
    { label: 'Edit', submenu: [{ role: 'copy' as const }] },
    { label: 'View', submenu: [{ role: 'reload' as const }] },
    { label: 'Help', role: 'help' as const, submenu: [{ label: 'Docs' }] },
  ];
  const linuxInjected = injectServerSubmenuIntoTemplate(linuxTemplate, serverItems, 'linux');
  const fileSubmenu = linuxInjected[0]!.submenu as Array<{ id?: string; role?: string }>;
  const linuxServerIdx = fileSubmenu.findIndex((item) => item.id === SERVER_MENU_ID);
  const quitIdx = fileSubmenu.findIndex((item) => item.role === 'quit');
  assert.ok(linuxServerIdx > 0 && linuxServerIdx < quitIdx);
});

test('desktop-i18n resolves system languages, round-trips preferred languages arg, and localizes menu & offline page', () => {
  assert.equal(resolveDesktopLocale(['zh-Hans-SG', 'en-SG']), 'zh_CN');
  assert.equal(resolveDesktopLocale(['zh-Hant-TW', 'en-US']), 'zh_Hant');
  assert.equal(resolveDesktopLocale(['zh_HK']), 'zh_Hant');
  assert.equal(resolveDesktopLocale(['ja-JP']), 'ja');
  assert.equal(resolveDesktopLocale(['ko-KR']), 'ko');
  assert.equal(resolveDesktopLocale(['es-ES']), 'es');
  assert.equal(resolveDesktopLocale(['fr-FR']), 'fr');
  assert.equal(resolveDesktopLocale(['ru-RU']), 'ru');
  assert.equal(resolveDesktopLocale(['xx-Unknown']), 'en');

  const serialized = serializePreferredSystemLanguagesArg(['zh-Hans-SG', 'en-SG']);
  assert.deepEqual(
    readPreferredSystemLanguagesArg(['--foo', serialized, '--bar']),
    ['zh-Hans-SG', 'en-SG']
  );
  assert.deepEqual(readPreferredSystemLanguagesArg(['--foo']), []);

  const zhMenu = getDesktopMenuCopy('zh_CN');
  assert.equal(zhMenu.serverMenuLabel, '服务器');
  assert.equal(zhMenu.localModeLabel, '本地模式（无需服务器）');

  const zhHtml = renderCloudLoadFailureHtml({
    serverName: '家庭节点',
    targetOrigin: 'https://203.0.113.10:8443',
    errorDescription: 'ERR_CONNECTION_REFUSED (-102)',
    localRuntimeAvailable: true,
    locale: 'zh_CN',
  });
  assert.ok(zhHtml.includes('<html lang="zh-CN">'));
  assert.ok(zhHtml.includes('无法连接到 家庭节点'));
  assert.ok(zhHtml.includes('使用本地模式（无需服务器）'));
  assert.ok(zhHtml.includes('重新连接'));
});

test('resolveLocalOnboardingWorkspaceContext commits implicit local workspace during Local Mode onboarding', () => {
  // Cloud mode never auto-commits
  assert.equal(
    resolveLocalOnboardingWorkspaceContext({
      isLocalPlatform: false,
      implicitWorkspace: { id: 'lw_123', slug: 'local' },
      currentSlug: null,
      currentWorkspaceId: null,
    }),
    null
  );

  // Pending implicit workspace (CLI still booting)
  assert.equal(
    resolveLocalOnboardingWorkspaceContext({
      isLocalPlatform: true,
      implicitWorkspace: null,
      currentSlug: null,
      currentWorkspaceId: null,
    }),
    null
  );

  // Fresh onboarding window with missing workspaceSlug -> commits implicit local workspace
  assert.deepEqual(
    resolveLocalOnboardingWorkspaceContext({
      isLocalPlatform: true,
      implicitWorkspace: { id: 'lw_abc', slug: 'local' },
      currentSlug: null,
      currentWorkspaceId: null,
    }),
    { slug: 'local', workspaceId: 'lw_abc' }
  );

  // Missing slug defaults to 'local'
  assert.deepEqual(
    resolveLocalOnboardingWorkspaceContext({
      isLocalPlatform: true,
      implicitWorkspace: { id: 'lw_abc', slug: null },
      currentSlug: null,
      currentWorkspaceId: null,
    }),
    { slug: 'local', workspaceId: 'lw_abc' }
  );

  // Already committed -> idempotent no-op
  assert.equal(
    resolveLocalOnboardingWorkspaceContext({
      isLocalPlatform: true,
      implicitWorkspace: { id: 'lw_abc', slug: 'local' },
      currentSlug: 'local',
      currentWorkspaceId: 'lw_abc',
    }),
    null
  );
});

test('resolveLodyNestWorkspaceBrandName rebrands Local Mode sidebar nameplate to LodyNest without altering Cloud workspaces', () => {
  assert.equal(
    resolveLodyNestWorkspaceBrandName({ workspaceName: 'Lody', workspaceSwitcherEnabled: false }),
    'LodyNest'
  );
  assert.equal(
    resolveLodyNestWorkspaceBrandName({ workspaceName: 'local', workspaceSwitcherEnabled: false }),
    'LodyNest'
  );
  assert.equal(
    resolveLodyNestWorkspaceBrandName({ workspaceName: '', workspaceSwitcherEnabled: false }),
    'LodyNest'
  );
  assert.equal(
    resolveLodyNestWorkspaceBrandName({ workspaceName: 'Team Alpha', workspaceSwitcherEnabled: true }),
    'Team Alpha'
  );
  assert.equal(
    resolveLodyNestWorkspaceBrandName({ workspaceName: 'Lody', workspaceSwitcherEnabled: true }),
    'Lody'
  );
});

test('insertLodyNestSettingsTabs places Mesh Network and Data Migration directly below preferences without duplicating', () => {
  const upstream = [
    { id: 'account' },
    { id: 'preferences' },
    { id: 'machines' },
    { id: 'about' },
  ];
  const extraTabs = [{ id: LODYNEST_MESH_TAB_ID }, { id: LODYNEST_MIGRATION_TAB_ID }];

  const inserted = insertLodyNestSettingsTabs(upstream, extraTabs);
  assert.deepEqual(
    inserted.map((t) => t.id),
    ['account', 'preferences', LODYNEST_MESH_TAB_ID, LODYNEST_MIGRATION_TAB_ID, 'machines', 'about']
  );

  // Idempotent when already present
  const again = insertLodyNestSettingsTabs(inserted, extraTabs);
  assert.deepEqual(
    again.map((t) => t.id),
    ['account', 'preferences', LODYNEST_MESH_TAB_ID, LODYNEST_MIGRATION_TAB_ID, 'machines', 'about']
  );

  // Fallback when preferences is absent
  const withoutPrefs = insertLodyNestSettingsTabs([{ id: 'about' }], extraTabs);
  assert.deepEqual(
    withoutPrefs.map((t) => t.id),
    [LODYNEST_MESH_TAB_ID, LODYNEST_MIGRATION_TAB_ID, 'about']
  );
});

test('transformUpstreamDesktopSettingsModal cleanly injects Mesh Network and Data Migration panels into real upstream modal', () => {
  const upstreamModalPath = path.resolve(
    import.meta.dirname,
    '../../../../packages/components/src/components/settings/desktop-settings-modal.tsx'
  );
  const upstreamSource = fs.readFileSync(upstreamModalPath, 'utf8');
  const transformed = transformUpstreamDesktopSettingsModal(
    upstreamSource,
    '/abs/selfhost-mesh-setting.tsx',
    '/abs/selfhost-migration-setting.tsx'
  );

  assert.ok(
    transformed.includes(
      'import { LodyNestMeshSettingsComponent } from "/abs/selfhost-mesh-setting.tsx";\n'
    )
  );
  assert.ok(
    transformed.includes(
      'import { LodyNestMigrationSettingsComponent } from "/abs/selfhost-migration-setting.tsx";\n'
    )
  );
  assert.equal(transformed.includes('LodyNestServerSettingsComponent'), false);
  const hookIdx = transformed.indexOf('useAtom(settingsSelectedMachineIdAtom)');
  const meshBranchIdx = transformed.indexOf(
    `if ((tabId as string) === "${LODYNEST_MESH_TAB_ID}") return <LodyNestMeshSettingsComponent />;`
  );
  const migBranchIdx = transformed.indexOf(
    `if ((tabId as string) === "${LODYNEST_MIGRATION_TAB_ID}") return <LodyNestMigrationSettingsComponent />;`
  );
  const switchIdx = transformed.indexOf('switch (tabId) {');
  assert.ok(hookIdx > 0 && meshBranchIdx > hookIdx && migBranchIdx > meshBranchIdx && switchIdx > migBranchIdx);

  // Idempotent
  assert.equal(
    transformUpstreamDesktopSettingsModal(
      transformed,
      '/abs/selfhost-mesh-setting.tsx',
      '/abs/selfhost-migration-setting.tsx'
    ),
    transformed
  );

  // Guardrail fails loudly if upstream refactors the anchor
  assert.throws(
    () => transformUpstreamDesktopSettingsModal('export function Other() {}', '/abs/x.tsx'),
    /SettingsTabContent/
  );
});

test('lodynest-i18n defines Mesh Network, Data Migration, and LodyNest developer attribution across all 8 languages', () => {
  const i18nPath = path.resolve(import.meta.dirname, '../../web/src/lodynest-i18n.ts');
  const source = fs.readFileSync(i18nPath, 'utf8');
  for (const key of [
    "'settings.tabs.meshNetwork'",
    "'settings.tabs.dataMigration'",
    "'settings.migration.lead'",
    "'settings.migration.shortLead'",
    "'settings.migration.importFromLody'",
    "'settings.migration.exportToLody'",
    "'settings.migration.advancedToggle'",
    "'settings.migration.summaryCounts'",
    "'settings.migration.conflictsTitle'",
    "'settings.migration.developedByHelper'",
    "'settings.migration.footerAttribution'",
  ]) {
    const matches = source.split(key).length - 1;
    assert.equal(matches, 8, `expected ${key} in all 8 locales, found ${matches}`);
  }
  assert.ok(source.includes('由 LodyNest 开发'));
  assert.ok(source.includes('Developed by LodyNest'));
});

test('selfhost-daemon-installation builds LodyNest pairing commands and routes Local Mode to interconnect guide', () => {
  assert.equal(shouldShowLodyNestLocalInterconnectGuide({ isLocalPlatform: true, createError: 'missing_context' }), true);
  assert.equal(shouldShowLodyNestLocalInterconnectGuide({ isLocalPlatform: true, createError: null }), true);
  assert.equal(shouldShowLodyNestLocalInterconnectGuide({ isLocalPlatform: false, createError: 'network' }), false);

  const withToken = buildDaemonInstallCommands({ auth: 'tok_abc123' });
  assert.equal(withToken.command, "lodynest cloud pair --token 'tok_abc123' && lodynest start");
  assert.equal(withToken.windowsCommand, "lodynest cloud pair --token 'tok_abc123'; lodynest start");
  assert.equal(withToken.command.includes('lody.ai'), false);

  const withE2eeOffer = buildDaemonInstallCommands({ e2eeOffer: 'eyJ2ZXJzaW9uIjoyfQ_abc-123' });
  assert.equal(
    withE2eeOffer.command,
    "lodynest machine pair --offer 'eyJ2ZXJzaW9uIjoyfQ_abc-123'"
  );
  assert.equal(
    withE2eeOffer.windowsCommand,
    "lodynest machine pair --offer 'eyJ2ZXJzaW9uIjoyfQ_abc-123'"
  );
  assert.throws(
    () => buildDaemonInstallCommands({ auth: 'tok_abc123', e2eeOffer: 'eyJ2ZXJzaW9uIjoyfQ' }),
    /Invalid encrypted machine pairing command/
  );
  assert.throws(
    () => buildDaemonInstallCommands({ e2eeOffer: 'bad offer!' }),
    /Invalid encrypted machine pairing command/
  );

  const generic = buildDaemonInstallCommands();
  assert.ok(generic.command.includes('lodynest cloud connect'));
  assert.ok(LODYNEST_SERVER_QUICKSTART_COMMAND.includes('lodynest server init'));
  assert.throws(() => buildDaemonInstallCommands({ auth: 'bad\ntoken' }), /Invalid machine pairing credential/);

  const i18nPath = path.resolve(import.meta.dirname, '../../web/src/lodynest-i18n.ts');
  const i18nSource = fs.readFileSync(i18nPath, 'utf8');
  for (const key of [
    "'pairing.local.title'",
    "'pairing.local.description'",
    "'pairing.local.openServerSettings'",
    "'pairing.cloud.bootstrapTitle'",
  ]) {
    const matches = i18nSource.split(key).length - 1;
    assert.equal(matches, 8, `expected ${key} in all 8 locales, found ${matches}`);
  }
});

test('selfhost-about-links points primary links to LodyNest and resolves upstream Lody links across locales', () => {
  assert.equal(resolveLodySiteLocalePrefix('zh_CN'), '/zh');
  assert.equal(resolveLodySiteLocalePrefix('zh-TW'), '/zh-hant');
  assert.equal(resolveLodySiteLocalePrefix('ja-JP'), '/ja');
  assert.equal(resolveLodySiteLocalePrefix('en-US'), '');
  assert.equal(resolveLodySiteLocalePrefix(undefined), '');

  const zhLinks = buildLodyNestAboutLinks('zh_CN');
  assert.deepEqual(zhLinks.lodyNest, {
    repo: LODYNEST_REPO_URL,
    releases: LODYNEST_RELEASES_URL,
    docs: LODYNEST_SELFHOST_DOCS_URL,
    issues: LODYNEST_ISSUES_URL,
    docker: LODYNEST_DOCKER_URL,
  });
  assert.equal(zhLinks.lodyNest.repo, 'https://github.com/snwct/LodyNest');
  assert.equal(zhLinks.lodyUpstream.website, 'https://lody.ai/zh/');
  assert.equal(zhLinks.lodyUpstream.docs, 'https://lody.ai/zh/docs/');
  assert.equal(zhLinks.lodyUpstream.download, 'https://lody.ai/zh/download');
  assert.equal(zhLinks.lodyUpstream.repo, LODY_UPSTREAM_REPO_URL);
  assert.equal(zhLinks.lodyUpstream.license, LODY_UPSTREAM_LICENSE_URL);
  assert.equal(zhLinks.lodyUpstream.discord, LODY_UPSTREAM_DISCORD_URL);

  const enLinks = buildLodyNestAboutLinks('en');
  assert.equal(enLinks.lodyUpstream.website, 'https://lody.ai/');
  assert.equal(enLinks.lodyUpstream.docs, 'https://lody.ai/docs/');
  assert.equal(enLinks.lodyUpstream.download, 'https://lody.ai/download');

  const i18nPath = path.resolve(import.meta.dirname, '../../web/src/lodynest-i18n.ts');
  const i18nSource = fs.readFileSync(i18nPath, 'utf8');
  for (const key of [
    "'settings.about.lodyNestVersionLine'",
    "'settings.about.lodyNestRepo'",
    "'settings.about.upstreamBadge'",
    "'settings.about.upstreamTitle'",
    "'settings.about.upstreamDescription'",
    "'settings.about.lodyWebsite'",
    "'settings.about.lodyRepo'",
    "'settings.about.lodyDocs'",
    "'settings.about.lodyDownload'",
    "'settings.about.lodyCommunity'",
  ]) {
    const matches = i18nSource.split(key).length - 1;
    assert.equal(matches, 8, `expected ${key} in all 8 locales, found ${matches}`);
  }
});

test('selfhost-native-folder-picker gates OS picker to local machine and injects cleanly into real upstream dialog', () => {
  // Desktop Local Mode -> eligible
  assert.equal(
    canUseNativeSystemFolderPicker({
      hasNativePicker: true,
      isLocalPlatform: true,
      localMachineId: null,
      selectedMachineId: 'machine_local',
      selectedMachineOnline: true,
      selectedMachineCanAdd: true,
    }),
    true
  );

  // Desktop Cloud Mode browsing THIS local machine -> eligible
  assert.equal(
    canUseNativeSystemFolderPicker({
      hasNativePicker: true,
      isLocalPlatform: false,
      localMachineId: 'machine_mac',
      selectedMachineId: 'machine_mac',
      selectedMachineOnline: true,
      selectedMachineCanAdd: true,
    }),
    true
  );

  // Desktop Cloud Mode browsing a REMOTE Linux VPS -> ineligible
  assert.equal(
    canUseNativeSystemFolderPicker({
      hasNativePicker: true,
      isLocalPlatform: false,
      localMachineId: 'machine_mac',
      selectedMachineId: 'machine_remote_vps',
      selectedMachineOnline: true,
      selectedMachineCanAdd: true,
    }),
    false
  );

  // Regular web browser (no Electron dialog IPC) -> ineligible
  assert.equal(
    canUseNativeSystemFolderPicker({
      hasNativePicker: false,
      isLocalPlatform: true,
      localMachineId: 'machine_mac',
      selectedMachineId: 'machine_mac',
      selectedMachineOnline: true,
      selectedMachineCanAdd: true,
    }),
    false
  );

  // Offline or read-only machine -> ineligible
  assert.equal(
    canUseNativeSystemFolderPicker({
      hasNativePicker: true,
      isLocalPlatform: true,
      localMachineId: 'machine_mac',
      selectedMachineId: 'machine_mac',
      selectedMachineOnline: false,
      selectedMachineCanAdd: true,
    }),
    false
  );

  // Transform against REAL upstream add-local-project-dialog.tsx
  const upstreamDialogPath = path.resolve(
    import.meta.dirname,
    '../../../../packages/components/src/components/local-projects/add-local-project-dialog.tsx'
  );
  const upstreamSource = fs.readFileSync(upstreamDialogPath, 'utf8');
  const transformed = transformUpstreamAddLocalProjectDialog(
    upstreamSource,
    '/abs/selfhost-native-folder-picker.tsx'
  );

  assert.ok(
    transformed.includes(
      'import { LodyNestNativeFolderPickerAction } from "/abs/selfhost-native-folder-picker.tsx";\n'
    )
  );
  assert.ok(transformed.includes('nativePickerAction={'));
  assert.ok(transformed.includes('nativePickerAction?: ReactNode;'));
  assert.ok(transformed.includes('{nativePickerAction}'));

  // Idempotent
  assert.equal(
    transformUpstreamAddLocalProjectDialog(transformed, '/abs/selfhost-native-folder-picker.tsx'),
    transformed
  );

  // Windows CRLF checkout compatibility
  const crlfSource = upstreamSource.replaceAll('\r\n', '\n').replaceAll('\n', '\r\n');
  assert.equal(
    transformUpstreamAddLocalProjectDialog(crlfSource, '/abs/selfhost-native-folder-picker.tsx'),
    transformed
  );

  // Fails loudly on refactored upstream
  assert.throws(
    () => transformUpstreamAddLocalProjectDialog('export function Other() {}', '/abs/x.tsx'),
    /add-local-project-dialog\.tsx/
  );

  // 8-language coverage
  const i18nPath = path.resolve(import.meta.dirname, '../../web/src/lodynest-i18n.ts');
  const i18nSource = fs.readFileSync(i18nPath, 'utf8');
  for (const key of [
    "'localProjects.add.systemPicker'",
    "'localProjects.add.systemPickerHint'",
    "'localProjects.add.systemPickerHomeNotice'",
    "'localProjects.add.systemPickerFailed'",
  ]) {
    const matches = i18nSource.split(key).length - 1;
    assert.equal(matches, 8, `expected ${key} in all 8 locales, found ${matches}`);
  }
});

test('local-host loopback CA pinning verification passes strict SPKI check', () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-desktop-host-home-'));
  const tmpServer = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-desktop-host-srv-'));
  try {
    const init = initServerState({
      dataDir: tmpServer,
      port: 9443,
      name: 'Studio Mac',
      detectTailscale: false,
    });
    const profile = upsertLocalHostProfile({
      port: 9443,
      serverName: 'Studio Mac',
      caCertPath: init.paths.caCertPath,
      caFingerprintHex: init.caFingerprint.hex,
      caFingerprintHuman: init.caFingerprint.humanCode,
      homeDir: tmpHome,
    });
    assert.equal(profile.id, LOCAL_HOST_PROFILE_ID);
    assert.equal(profile.publicOrigin, 'https://127.0.0.1:9443');
    assert.equal(profile.isLocalHost, true);

    const leafCertPem = fs.readFileSync(init.paths.leafCertPath, 'utf8');
    const caCertPem = fs.readFileSync(profile.caCertPath, 'utf8');
    assert.equal(
      verifyElectronCertWithPinnedCa({
        hostname: '127.0.0.1',
        leafCertPem,
        profile,
        caCertPem,
      }),
      0
    );
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
    fs.rmSync(tmpServer, { recursive: true, force: true });
  }
});

test('upstream TodayCompanion uses PopupWindowShell with full-document stylesheet and CSSOM mirroring', () => {
  const todayCompanionPath = path.resolve(
    import.meta.dirname,
    '../../../../packages/components/src/components/today/today-companion.tsx'
  );
  const popupPortalPath = path.resolve(
    import.meta.dirname,
    '../../../../packages/components/src/lib/popup-window-portal.tsx'
  );
  const todaySource = fs.readFileSync(todayCompanionPath, 'utf8');
  const portalSource = fs.readFileSync(popupPortalPath, 'utf8');

  assert.ok(todaySource.includes("from '@/lib/popup-window-portal'"));
  assert.ok(todaySource.includes('<PopupWindowShell'));

  // Ensure upstream PopupWindowShell continues mirroring stylesheets across head + body
  // (where bootShellPlugin relocates entry CSS) and CSSOM sheet.cssRules for plugin themes.
  assert.ok(portalSource.includes("source.querySelectorAll('link[rel=\"stylesheet\"], style')"));
  assert.ok(portalSource.includes('element.sheet?.cssRules'));
  assert.ok(portalSource.includes('bodyStyleObserver.observe(source.body'));
});

test('mergeLocalAndMeshWorkspaces stays local without remote peers and upgrades in-place to dual mode with zero lw_* migration', () => {
  const localWs = { id: 'lw_local_primary', name: 'My MacBook', slug: 'local', role: 'owner' };

  // When Mesh has no remote workspaces (or only local echo), syncMode remains 'local'
  const localOnly = mergeLocalAndMeshWorkspaces({
    localWorkspace: localWs,
    meshWorkspaces: [
      { id: 'lw_local_primary', name: 'My MacBook', slug: 'local', role: 'owner', originKind: 'local' },
    ],
  });
  assert.equal(localOnly.syncMode, 'local');
  assert.deepEqual(localOnly.workspaces, [localWs]);

  // Adding own remote device + shared teammate workspace upgrades to 'dual' without dropping lw_*
  const dual = mergeLocalAndMeshWorkspaces({
    localWorkspace: localWs,
    meshWorkspaces: [
      { id: 'lw_local_primary', name: 'Duplicate Local', slug: 'local', role: 'owner', originKind: 'own-remote' },
      { id: 'mesh_ws_office_mac', name: 'Office Mac Studio', slug: 'office-mac', role: 'owner', originKind: 'own-remote' },
      { id: 'mesh_shared_alice', name: 'Alice Backend (Shared)', slug: 'alice-shared', role: 'member', originKind: 'shared-with-me' },
    ],
  });
  assert.equal(dual.syncMode, 'dual');
  assert.deepEqual(
    dual.workspaces.map((w) => w.id),
    ['lw_local_primary', 'mesh_ws_office_mac', 'mesh_shared_alice']
  );

  assert.equal(
    resolveNextActiveWorkspaceId({ currentActiveId: 'mesh_shared_alice', workspaces: dual.workspaces }),
    'mesh_shared_alice'
  );
  assert.equal(
    resolveNextActiveWorkspaceId({ currentActiveId: 'mesh_removed_ws', workspaces: dual.workspaces }),
    'lw_local_primary'
  );
  assert.equal(resolveNextActiveWorkspaceId({ currentActiveId: null, workspaces: [] }), null);
});

test('legacy Server Management UI and embedded 8443 desktop server stay removed in favor of Mesh + Data Migration', () => {
  const modalPath = path.resolve(
    import.meta.dirname,
    '../../../../packages/components/src/components/settings/desktop-settings-modal.tsx'
  );
  const upstreamSource = fs.readFileSync(modalPath, 'utf8');
  const transformed = transformUpstreamDesktopSettingsModal(
    upstreamSource,
    '/virtual/selfhost-mesh-setting.tsx',
    '/virtual/selfhost-migration-setting.tsx'
  );

  assert.equal(transformed.includes('LodyNestServerSettingsComponent'), false);
  assert.ok(transformed.includes('LodyNestMeshSettingsComponent'));
  assert.ok(transformed.includes('LodyNestMigrationSettingsComponent'));
  assert.ok(transformed.includes(`=== "${LODYNEST_MESH_TAB_ID}"`));
  assert.ok(transformed.includes(`=== "${LODYNEST_MIGRATION_TAB_ID}"`));

  // Idempotent on second pass
  const second = transformUpstreamDesktopSettingsModal(
    transformed,
    '/virtual/selfhost-mesh-setting.tsx',
    '/virtual/selfhost-migration-setting.tsx'
  );
  assert.equal(second, transformed);

  // Legacy Server Management page & desktop 8443 embedded host manager are removed
  const serverSettingPath = path.resolve(
    import.meta.dirname,
    '../../web/src/selfhost-server-setting.tsx'
  );
  const embeddedServerPath = path.resolve(import.meta.dirname, '../src/embedded-server.ts');
  assert.equal(fs.existsSync(serverSettingPath), false);
  assert.equal(fs.existsSync(embeddedServerPath), false);

  // insertLodyNestSettingsTabs inserts mesh and migration right after preferences
  const ordered = insertLodyNestSettingsTabs(
    [{ id: 'account' }, { id: 'preferences' }, { id: 'about' }],
    [{ id: LODYNEST_MESH_TAB_ID }, { id: LODYNEST_MIGRATION_TAB_ID }]
  );
  assert.deepEqual(
    ordered.map((t) => t.id),
    ['account', 'preferences', LODYNEST_MESH_TAB_ID, LODYNEST_MIGRATION_TAB_ID, 'about']
  );
});

test('lodynest-i18n executes top-level merges cleanly and covers all canonical SupportedLanguage locales for Mesh Network settings', () => {
  const i18nPath = path.resolve(import.meta.dirname, '../../web/src/lodynest-i18n.ts');
  const meshUiPath = path.resolve(import.meta.dirname, '../../web/src/selfhost-mesh-setting.tsx');
  const i18nSource = fs.readFileSync(i18nPath, 'utf8');
  const meshUiSource = fs.readFileSync(meshUiPath, 'utf8');

  // Execute the real module body (stripping TypeScript annotations and import/export keywords)
  // so top-level Object.assign merges against LODYNEST_I18N_OVERLAYS fail fast on any key drift.
  const stripped = stripTypeScriptTypes(i18nSource, { mode: 'strip' })
    .replace(/^\s*import\s+[\s\S]*?from\s+['"][^'"]+['"];?\s*$/gm, '')
    .replace(/\bexport\s+(?=(?:const|function|let|var)\b)/g, '');

  const registeredBundles = new Map<string, Record<string, string>>();
  const i18nextMock = {
    isInitialized: true,
    language: 'zh_Hant',
    resolvedLanguage: 'zh_Hant',
    addResourceBundle(lang: string, _ns: string, bundle: Record<string, string>) {
      registeredBundles.set(lang, { ...(registeredBundles.get(lang) ?? {}), ...bundle });
    },
    on() {},
  };

  const evaluateModule = new Function(
    'i18next',
    'bcp47ToSupportedLanguage',
    'normalizeSupportedLanguage',
    `${stripped}\nreturn { LODYNEST_I18N_OVERLAYS, MESH_I18N_OVERLAYS, ensureLodyNestI18nOverlay };`
  );

  const loaded = evaluateModule(
    i18nextMock,
    bcp47ToSupportedLanguage,
    normalizeSupportedLanguage
  ) as {
    LODYNEST_I18N_OVERLAYS: Record<string, Record<string, string>>;
    MESH_I18N_OVERLAYS: Record<string, Record<string, string>>;
    ensureLodyNestI18nOverlay: () => void;
  };

  const canonicalLocales = [...SUPPORTED_LANGUAGES].sort();
  assert.deepEqual(Object.keys(loaded.LODYNEST_I18N_OVERLAYS).sort(), canonicalLocales);
  assert.deepEqual(Object.keys(loaded.MESH_I18N_OVERLAYS).sort(), canonicalLocales);

  const usedKeys = new Set<string>([
    'settings.tabs.meshNetwork',
    'settings.categories.meshNetwork.description',
  ]);
  for (const match of meshUiSource.matchAll(/t\('(settings\.mesh\.[a-zA-Z0-9_.]+)'\)/g)) {
    usedKeys.add(match[1]!);
  }
  assert.ok(usedKeys.size >= 35, `expected >=35 mesh i18n keys, found ${usedKeys.size}`);

  loaded.ensureLodyNestI18nOverlay();
  for (const locale of SUPPORTED_LANGUAGES) {
    const mergedBundle = registeredBundles.get(locale);
    assert.ok(mergedBundle, `expected registered i18n bundle for ${locale}`);
    for (const key of usedKeys) {
      assert.ok(
        typeof mergedBundle[key] === 'string' && mergedBundle[key]!.trim().length > 0,
        `expected non-empty translation for ${locale}.${key}`
      );
    }
  }
});

test('DesktopMeshManager lifecycle: default port 8787, personal pairing with LAN short code, in-place team upgrade, and local peer blocklist', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-desktop-mesh-'));
  const meshDataDir = path.join(tmpDir, 'mesh');
  const localLodyDir = path.join(tmpDir, 'lody-local');
  fs.mkdirSync(localLodyDir, { recursive: true });

  // Default preferences use TCP 8787
  const defaultPrefs = readDesktopMeshPreferences(meshDataDir);
  assert.equal(defaultPrefs.port, MESH_DEFAULT_PORT);
  assert.equal(defaultPrefs.port, 8787);
  assert.equal(defaultPrefs.enabled, false);

  // Custom preferences round-trip cleanly
  writeDesktopMeshPreferences({ version: 1, enabled: false, port: 0, deviceName: 'Desktop Test Mac' }, meshDataDir);
  assert.equal(readDesktopMeshPreferences(meshDataDir).deviceName, 'Desktop Test Mac');

  const events: string[] = [];
  const manager = new DesktopMeshManager({
    dataDir: meshDataDir,
    localLodyDataDir: localLodyDir,
    onStateChange: (snap) => {
      events.push(`${snap.networkMode ?? 'none'}:${snap.running ? 'up' : 'down'}`);
    },
  });

  try {
    // 1. Create Personal Mesh on ephemeral port (fallback enabled)
    const created = await manager.createNetwork({
      mode: 'personal',
      port: 0,
      networkName: 'My Personal Mesh',
    });
    assert.equal(created.running, true);
    assert.equal(created.initialized, true);
    assert.equal(created.networkMode, 'personal');
    assert.ok(created.loopbackOrigin && created.loopbackToken);
    const originalNetworkId = created.networkId;
    assert.ok(originalNetworkId);

    // 2. Start Pairing (128-bit URI + 8-char LAN short code) — never leak pairSecret in snapshots
    const pair = await manager.startPairing({ withLanShortCode: true, ttlMs: 60_000 });
    assert.ok(pair.pairUri.startsWith('lodynest://pair/v1?'));
    assert.match(pair.lanShortCode ?? '', /^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
    assert.equal('pairSecret' in (pair as unknown as Record<string, unknown>), false);
    assert.equal(manager.getSnapshot().activePairing?.pairUri, pair.pairUri);
    assert.equal(
      'pairSecret' in ((manager.getSnapshot().activePairing ?? {}) as unknown as Record<string, unknown>),
      false
    );

    // 3. Upgrade Personal -> Team in place without changing networkId
    const upgraded = await manager.upgradeToTeam({
      ownerEmail: 'owner@desktop.mesh',
      ownerPassword: 'DesktopPassword!2026',
    });
    assert.equal(upgraded.networkMode, 'team');
    assert.equal(upgraded.networkId, originalNetworkId);

    // 4. Create Team Invite URI
    const invite = await manager.createTeamInvite({ role: 'member', maxUses: 1 });
    assert.ok(invite.inviteUri.startsWith('lodynest://invite/v1?'));

    // 5. Local emergency blocklist works unilaterally
    const fakePeerId = 'peer-lost-laptop-123';
    const afterBlock = await manager.blockPeer(fakePeerId, 'lost laptop');
    assert.equal(afterBlock.running, true);
    await manager.unblockPeer(fakePeerId);

    // 6. Connection address settings: default LAN-only, update to add Tailscale & Public, verify pairing URI & persistence
    assert.deepEqual(manager.getSnapshot().connectionAddresses, {
      allowLan: true,
      allowTailscale: false,
      allowPublic: false,
    });
    await assert.rejects(
      () => manager.updateConnectionAddresses({ allowLan: true, allowTailscale: true }),
      /Tailscale/
    );
    await assert.rejects(
      () =>
        manager.updateConnectionAddresses({
          allowLan: true,
          allowPublic: true,
          publicAddress: '192.168.1.5',
        }),
      /Invalid Public address/
    );
    const withRemoteAddrs = await manager.updateConnectionAddresses({
      allowLan: true,
      allowTailscale: true,
      tailscaleAddress: 'desktop-test.tailnet.ts.net',
      allowPublic: true,
      publicAddress: 'mesh.example.com:9443',
    });
    assert.equal(withRemoteAddrs.connectionAddresses.allowTailscale, true);
    assert.equal(withRemoteAddrs.connectionAddresses.tailscaleAddress, 'desktop-test.tailnet.ts.net');
    assert.equal(withRemoteAddrs.connectionAddresses.allowPublic, true);
    assert.equal(withRemoteAddrs.connectionAddresses.publicAddress, 'mesh.example.com:9443');
    assert.ok(
      withRemoteAddrs.resolvedEndpoints.some(
        (e) => e.kind === 'tailscale' && e.host === 'desktop-test.tailnet.ts.net'
      )
    );
    assert.ok(
      withRemoteAddrs.resolvedEndpoints.some(
        (e) => e.kind === 'public' && e.origin === 'https://mesh.example.com:9443'
      )
    );
    assert.equal(
      readDesktopMeshPreferences(meshDataDir).connectionAddresses.publicAddress,
      'mesh.example.com:9443'
    );

    // Medium #6 regression: in-process Desktop remote IPC bridge survives node restart (`updateConnectionAddresses`)!
    const wsBefore = await manager.invokeRemoteMeshIpc('mesh.listWorkspaces');
    assert.ok(Array.isArray(wsBefore));
    await manager.updateConnectionAddresses({
      allowLan: true,
      allowTailscale: true,
      tailscaleAddress: 'desktop-test-2.tailnet.ts.net',
      allowPublic: true,
      publicAddress: 'mesh.example.com:9443',
    });
    const wsAfterRestart = await manager.invokeRemoteMeshIpc('mesh.listWorkspaces');
    assert.ok(Array.isArray(wsAfterRestart));

    // 6.5 LodyNest Web controls on DesktopMeshManager (default-closed -> enable -> enroll link -> disable -> reset)
    assert.equal(manager.getSnapshot().web.enabled, false);
    const enabledWeb = await manager.enableWeb({
      password: 'DesktopWebPass2026!',
      rpId: 'desktop-test.local',
    });
    assert.equal(enabledWeb.snapshot.web.enabled, true);
    assert.equal(enabledWeb.snapshot.web.hasPassword, true);
    assert.equal(enabledWeb.snapshot.web.passkeyRpId, 'desktop-test.local');
    const enroll = await manager.createWebPasskeyEnrollLink({ label: 'Desktop Passkey' });
    assert.ok(enroll.enrollUrl.includes('#enroll='));
    const disabledWeb = await manager.disableWeb();
    assert.equal(disabledWeb.web.enabled, false);
    const resetWeb = await manager.resetWebAuth();
    assert.equal(resetWeb.web.hasPassword, false);

    // 7. Stop cleanly
    const stopped = await manager.stop();
    assert.equal(stopped.running, false);
    assert.ok(events.length >= 2);
  } finally {
    await manager.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('local-file-preview-policy resolves Local Mode machine-id fallback and preserves priority & fail-closed boundaries', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lodynest-file-preview-id-'));
  const credentialsPath = path.join(tmpDir, 'credentials.json');
  const machineIdPath = path.join(tmpDir, 'machine-id');

  // Matches upstream `apps/electron/src/main/services/local-file-preview.ts:readFileMachineId`.
  const upstreamReadCredentials = async (filePath: string): Promise<string | null> => {
    try {
      const raw = JSON.parse(await fs.promises.readFile(filePath, 'utf8')) as {
        machine?: { machineId?: unknown };
      };
      const id = raw?.machine?.machineId;
      return typeof id === 'string' && id.trim().length > 0 ? id.trim() : null;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
      throw error;
    }
  };

  try {
    // 1. Neither credentials.json nor machine-id exists -> returns null (never authorizes missing identity)
    assert.equal(
      await readLocalFileMachineId(credentialsPath, upstreamReadCredentials, { env: {} }),
      null
    );
    assert.equal(readMachineIdFromDataDirSync(credentialsPath, { env: {} }), null);

    // 2. Local Mode: only `machine-id` exists (no `credentials.json`), including CRLF/whitespace
    fs.writeFileSync(machineIdPath, '  11111111-2222-3333-4444-555555555555\r\n', 'utf8');
    assert.equal(
      await readLocalFileMachineId(credentialsPath, upstreamReadCredentials, { env: {} }),
      '11111111-2222-3333-4444-555555555555'
    );
    assert.equal(
      readMachineIdFromDataDirSync(credentialsPath, { env: {} }),
      '11111111-2222-3333-4444-555555555555'
    );

    // 3. Invalid / corrupt machine-id contents are rejected (fail closed)
    fs.writeFileSync(machineIdPath, '../escape/path\n', 'utf8');
    assert.equal(
      await readLocalFileMachineId(credentialsPath, upstreamReadCredentials, { env: {} }),
      null
    );
    assert.equal(readMachineIdFromDataDirSync(credentialsPath, { env: {} }), null);
    assert.equal(parseValidMachineId('a'.repeat(129)), null);
    assert.equal(parseValidMachineId('   '), null);

    // Restore valid machine-id
    fs.writeFileSync(machineIdPath, 'local-machine-id-01\n', 'utf8');

    // 4. Cloud Mode: credentials.json takes precedence over machine-id
    fs.writeFileSync(
      credentialsPath,
      JSON.stringify({ machine: { machineId: '  cloud-machine-id-02  ' } }),
      'utf8'
    );
    assert.equal(
      await readLocalFileMachineId(credentialsPath, upstreamReadCredentials, { env: {} }),
      'cloud-machine-id-02'
    );
    assert.equal(
      readMachineIdFromDataDirSync(credentialsPath, { env: {} }),
      'cloud-machine-id-02'
    );

    // 5. LODY_MACHINE_ID env override takes precedence over both files; invalid env is ignored
    assert.equal(
      await readLocalFileMachineId(credentialsPath, upstreamReadCredentials, {
        env: { LODY_MACHINE_ID: ' env-machine-id-03 ' },
      }),
      'env-machine-id-03'
    );
    assert.equal(
      readMachineIdFromDataDirSync(credentialsPath, {
        env: { LODY_MACHINE_ID: ' env-machine-id-03 ' },
      }),
      'env-machine-id-03'
    );
    assert.equal(
      await readLocalFileMachineId(credentialsPath, upstreamReadCredentials, {
        env: { LODY_MACHINE_ID: 'invalid id with spaces' },
      }),
      'cloud-machine-id-02'
    );

    // 6. Credentials JSON missing machineId falls back to sibling machine-id
    fs.writeFileSync(credentialsPath, JSON.stringify({ user: { id: 'u1' } }), 'utf8');
    assert.equal(
      await readLocalFileMachineId(credentialsPath, upstreamReadCredentials, { env: {} }),
      'local-machine-id-01'
    );
    assert.equal(
      readMachineIdFromDataDirSync(credentialsPath, { env: {} }),
      'local-machine-id-01'
    );

    // 7. Corrupt credentials.json preserves upstream fail-closed throw in async preview lookup,
    // while best-effort sync CLI fallback recovers from sibling machine-id.
    fs.writeFileSync(credentialsPath, '{corrupt-json', 'utf8');
    await assert.rejects(
      () => readLocalFileMachineId(credentialsPath, upstreamReadCredentials, { env: {} }),
      SyntaxError
    );
    assert.equal(
      readMachineIdFromDataDirSync(credentialsPath, { env: {} }),
      'local-machine-id-01'
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('local-file-preview-policy transforms real upstream cli-service.ts cleanly and fails loudly on anchor drift', () => {
  const upstreamCliServicePath = path.resolve(
    import.meta.dirname,
    '../../../../apps/electron/src/main/services/cli-service.ts'
  );
  const upstreamSource = fs.readFileSync(upstreamCliServicePath, 'utf8');
  const transformed = transformUpstreamCliService(
    upstreamSource,
    '/abs/local-file-preview-policy.ts'
  );

  assert.ok(
    transformed.includes(
      'import { readMachineIdFromDataDirSync } from "/abs/local-file-preview-policy.ts";\n'
    )
  );
  assert.ok(transformed.includes('return readMachineIdFromDataDirSync(CLI_CREDENTIALS_PATH)'));

  // Idempotent
  assert.equal(
    transformUpstreamCliService(transformed, '/abs/local-file-preview-policy.ts'),
    transformed
  );

  // Windows CRLF checkout compatibility
  const crlfSource = upstreamSource.replaceAll('\r\n', '\n').replaceAll('\n', '\r\n');
  assert.equal(
    transformUpstreamCliService(crlfSource, '/abs/local-file-preview-policy.ts'),
    transformed
  );

  // Loud guardrail if upstream refactors the function
  assert.throws(
    () => transformUpstreamCliService('export class CliService {}', '/abs/x.ts'),
    /cli-service\.ts/
  );
});

test('selfhost-mesh-web-format parses browser sessions, validates Passkey RP IDs, and formats compact paths/timestamps', () => {
  // User-Agent parsing across desktop, mobile, and non-browser clients
  assert.deepEqual(
    parseWebSessionUserAgent(
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
    ),
    { label: 'Chrome · macOS', browser: 'Chrome', os: 'macOS', deviceKind: 'desktop' }
  );
  assert.deepEqual(
    parseWebSessionUserAgent(
      'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1'
    ),
    { label: 'Safari · iOS', browser: 'Safari', os: 'iOS', deviceKind: 'mobile' }
  );
  assert.deepEqual(
    parseWebSessionUserAgent(
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0'
    ),
    { label: 'Edge · Windows', browser: 'Edge', os: 'Windows', deviceKind: 'desktop' }
  );
  assert.deepEqual(
    parseWebSessionUserAgent(
      'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36'
    ),
    { label: 'Chrome · Android', browser: 'Chrome', os: 'Android', deviceKind: 'mobile' }
  );
  assert.deepEqual(parseWebSessionUserAgent('curl/8.7.1'), {
    label: 'curl/8.7.1',
    browser: null,
    os: null,
    deviceKind: 'unknown',
  });
  assert.deepEqual(parseWebSessionUserAgent(''), {
    label: 'Browser',
    browser: null,
    os: null,
    deviceKind: 'unknown',
  });

  // Passkey RP ID validation aligns with backend WebAuthn rules
  assert.equal(isInvalidPasskeyRpIdInput(''), false);
  assert.equal(isInvalidPasskeyRpIdInput('my-mac.tailnet.ts.net'), false);
  assert.equal(isInvalidPasskeyRpIdInput('localhost'), false);
  assert.equal(isInvalidPasskeyRpIdInput('192.168.0.31'), true);
  assert.equal(isInvalidPasskeyRpIdInput('::1'), true);
  assert.equal(isInvalidPasskeyRpIdInput('https://lody.example.com'), true);
  assert.equal(isInvalidPasskeyRpIdInput('lody.example.com:8787'), true);
  assert.equal(isInvalidPasskeyRpIdInput('*.example.com'), true);

  // Compact file path formatting preserves parent directory and filename
  assert.equal(
    formatCompactFilePath('/etc/letsencrypt/live/lody.example.com/fullchain.pem', 34),
    '…/lody.example.com/fullchain.pem'
  );
  assert.equal(formatCompactFilePath('/etc/ssl/cert.pem', 34), '/etc/ssl/cert.pem');

  // Same-day vs different-day timestamp formatting (deterministic injected clock)
  const sameDayNow = new Date(2026, 11, 8, 20, 15, 0).getTime();
  const sameDayTarget = new Date(2026, 11, 8, 9, 5, 0).getTime();
  const prevDayTarget = new Date(2026, 11, 7, 23, 45, 0).getTime();
  assert.equal(formatWebSessionTimestamp(sameDayTarget, sameDayNow), '09:05');
  assert.equal(formatWebSessionTimestamp(prevDayTarget, sameDayNow), '12-07 23:45');
  assert.equal(formatWebSessionTimestamp(null, sameDayNow), '');
});
