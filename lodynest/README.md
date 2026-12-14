# LodyNest

**LodyNest** (`lodynest/`) is the self-hosted cloud hub and upstream-compatible client companion subtree inside the `LodyNest` fork of [Lody](..) (`v0.122.0-nightly.3` / `e64a1b7a9`).

> **CLI install & Mesh networking:** See **[docs/cli-install.md](./docs/cli-install.md)** ([简体中文](./docs/cli-install.zh-CN.md)) and [`scripts/install.sh`](./scripts/install.sh).

It provides full multi-device collaboration, zero-knowledge E2EE sync & recovery, Web / CLI / Electron desktop access, headless SSH & serverless local support, and Tailscale hybrid mesh networking **without modifying a single line of upstream Lody source code outside `lodynest/`** (keeping upstream sync 100% conflict-free).

## Key Capabilities

- **Mesh Networking (`packages/mesh-core`, `mesh-transport`, `mesh-daemon`)**: Built-in peer-to-peer and encrypted WebSocket relay networking on `TCP 8787` backed by `node:sqlite`, keeping local `lw_*` workspaces in place without a separate database. Supports personal device pairing (`lodynest://pair/v1` links and 8-character LAN SPAKE2 codes), headless server hosts (`--role headless-host`), and Team Centers with invites, owner-signed workspace/session sharing (`MeshGrant`), and optional `--relay-only` routing. See [docs/cli-install.md](./docs/cli-install.md#4-mesh-networking-port-8787).
- **Zero-Domain / Arbitrary Public Port Entry (`https://<public-ip>:8443`)**: Single-origin HTTPS reverse proxy unifying Convex RPC/WS, Better Auth & HTTP Actions, Loro Durable Streams, Blob/Attachment storage, Tailscale preview proxy, and Web SPA on ONE port.
- **Zero-MITM Private PKI (`@lodynest/pki`)**: Pure Node `node:crypto` ECDSA P-256 10-year Private Root CA + multi-SAN Leaf certificates (IPv4, IPv6, Tailscale IP, MagicDNS, optional domain) with out-of-band SPKI SHA-256 fingerprint pinning via `lodynest://v1?url=...&ca=...` Bootstrap URIs and `/bootstrap` trust downloads (`.crt` + Apple `.mobileconfig`).
- **100% Upstream CloudApi Compatibility (`packages/convex-backend`)**: Implements all **31/31 namespaces (189/189 functions)** of upstream `@lody/cloud-api` including full M2 E2EE (ledger, key mailbox, epoch staging, join/account/auto/member/machine pairing with 30-minute offers, machine sharing CAS, recovery vault, security events), P0 core (including `machines.deregisterMachineFromCliToken` for `lody uninstall --remove-from-account`), P1 collab (usage with `unpricedModels` tracking, prompt shortcuts, session sharing), `nativeEngine` switch, `cloudMachines` stub (incl. `reportWakeClientMilestone`), and invite-only email/password Better Auth.
- **SQLite-First Zero-External-DB Architecture**: Embedded WAL `node:sqlite` Durable Streams (`@lodynest/streams-gateway`) with LSCE v2 + Content v0 Ed25519 E2EE admission, disk-backed Blob/Attachment edge (`@lodynest/blob-edge`), and managed `convex-local-backend` SQLite runtime — no external Postgres, Redis, S3, or mandatory Docker.
- **Tailscale Hybrid Mesh (`@lodynest/tailscale-bridge`)**: Dynamic Leaf SAN cert sync (preserving pinned Root CA SPKI), SSRF-guarded authenticated `/preview-proxy/:machineId/:token/*` replacing `cloudflared`, and optional self-hosted `derper` strictly enforcing `--verify-clients`.
- **Universal Host Mode (Any LodyNest Can Be a Server — GUI or Terminal)**:
  - **One-Command Terminal Host (`lodynest host`)**: Auto-discovers LAN + Tailscale endpoints, generates multi-SAN Private PKI, auto-downloads & extracts `convex-local-backend` (macOS/Linux/Windows), auto-deploys the pre-compiled pure-V8 Convex bundle (`convex-deploy-bundle.json.br`, zero `npm`/`npx`/Node worker dependency), and automatically connects the local machine as an online Agent Host.
  - **Built-in Desktop Server (`apps/desktop`)**: Enable **This Device as Server** right inside `Settings → Server Management` or the native `Server` menu to host a full LodyNest Hub + embedded Cloud Agent Host from `LodyNest.app` (bound strictly to the Desktop process lifecycle — stops cleanly on quit), complete with live LAN/Tailscale Bootstrap URIs, Root CA fingerprint, admin credentials, instant live-synced invite codes, and one-click local Desktop self-connect.
- **Native UI Fusion & Zero-Friction Multi-Mode Clients**:
  - **CLI (`@lodynest/cli`)**: Supports **Universal Host mode** (`lodynest host`), **Serverless Local mode** (`lodynest cloud mode local` / `lodynest --local ...`), **Headless / SSH mode** (auto-detects no-display/SSH, `lodynest cloud login --email ... --password-stdin`, `lodynest cloud pair --token ...`, `--install` systemd/launchd daemons), and multi-server Cloud profiles with isolated `LODY_DATA_DIR` & `NODE_EXTRA_CA_CERTS`.
  - **Web SPA (`@lodynest/web`)**: Zero-edit reuse of upstream `Lody/packages/components/src` via `/runtime-env.js`, `@lodynest/runtime-env-shim`, native `@lody/ui` StyleX `LoginPage` (`LoginDitherVisual` + `WindowDragStrip`), and native `Settings → Server Management` + `Settings → Data Migration`.
  - **Electron Desktop (`apps/desktop`)**: Launches straight into Local (serverless), Remote Cloud, or Built-in Server mode with zero blocking wall, isolated `userData` per mode/server, strict SPKI-pinned `setCertificateVerifyProc`, native OS `Server` menu, and in-place Built-in Server & profile management.

## Quick Start

### 0. Install the CLI or Start a Mesh Network (`8787`)

```bash
# Install on Debian / Ubuntu
curl -fsSL https://raw.githubusercontent.com/snwct/LodyNest/main/lodynest/scripts/install.sh | sudo bash

# Create and start a personal Mesh node on port 8787
lodynest mesh create --mode personal --name "My Mesh"
lodynest mesh start --listen-host 0.0.0.0
```

See **[docs/cli-install.md](./docs/cli-install.md)** ([简体中文](./docs/cli-install.zh-CN.md)) for installer flags, manual setup on macOS/Windows, `systemd` service files, and `lodynest mesh` / `lodynest team` commands.

### 1. Turn Any Machine Into a Server + Agent Host (Zero Config)

```bash
# Terminal / VPS / Homelab / LAN Desktop (auto-discovers LAN + Tailscale IPs,
# auto-downloads Convex, auto-deploys backend, and brings this machine online as an Agent Host)
node packages/cli/bin/lodynest.mjs host

# Or explicit VPS initialization & server-only start:
node packages/cli/bin/lodynest.mjs server init --public-ip <YOUR_PUBLIC_IP> --port 8443
node packages/cli/bin/lodynest.mjs server start
```

Or open **LodyNest Desktop → Settings → Server Management → This Device as Server → Start Server**.

Open `https://<HOST>:8443/bootstrap` in a browser to download the Root CA (`.crt` or Apple `.mobileconfig`), or copy any printed/displayed `lodynest://v1?...` Bootstrap URI.

### 2. Connect a Development Machine (GUI, Headless SSH, or Serverless Local)

```bash
# A. Serverless Local mode (no LodyNest hub needed; works on headless SSH boxes too)
node packages/cli/bin/lodynest.mjs cloud mode local
node packages/cli/bin/lodynest.mjs cloud daemon template --local --platform systemd --install

# B. Connect to a self-hosted LodyNest hub via live TLS SPKI SHA-256 pinning (zero MITM, zero browser)
node packages/cli/bin/lodynest.mjs cloud connect "lodynest://v1?url=...&ca=..." --name my-vps

# Headless terminal login or one-command machine pairing (no display / no browser required)
node packages/cli/bin/lodynest.mjs cloud login --email you@example.local --password-stdin
# or: node packages/cli/bin/lodynest.mjs cloud pair --token ln_pair_... --machine-name gpu-node-01

# Install systemd / launchd autostart daemon preserving NODE_EXTRA_CA_CERTS & LODY_DATA_DIR
node packages/cli/bin/lodynest.mjs cloud daemon template --platform systemd --install
```

### 3. Tailscale & Optional Private DERP

```bash
# Re-sign Leaf cert with live Tailscale IP / MagicDNS without changing Root CA SPKI pin
node packages/cli/bin/lodynest.mjs server tailscale sync-certs

# Print Tailscale ACL derpMap JSON snippet for self-hosted --verify-clients DERP
node packages/cli/bin/lodynest.mjs server derp config
```

## CI & Runnable Release Artifacts (GitHub Actions)

Dedicated zero-conflict workflows live in `.github/workflows/lodynest-ci.yml` and `.github/workflows/lodynest-release.yml` (upstream workflows are never modified).

- **Continuous CI (`LodyNest CI`)**: Runs on every push to `main` and PR, verifies all 4 upstream contract guards + unit tests, builds the dual-mode upstream CLI (`cloud` + `local`), LodyNest Web SPA, Desktop staging, portable Server+CLI tarball, and standalone Linux x64 SEA binary, and uploads runnable artifacts.
- **Full Multi-Platform Release (`LodyNest Release`)**: Triggered by pushing a `lodynest-v*` (or `v*`) tag or manually via **Actions → LodyNest Release → Run workflow**:
  - `lodynest-server-cli-<ver>.tar.gz` / `.zip` — portable Server + Unified CLI + auto-detected `web-dist/` + `deploy/`
  - `lodynest-standalone-<ver>-{linux,darwin,win32}-{x64,arm64}.{tar.gz,zip}` — zero-Node single-executable (Node 26 SEA) binaries bundled with `web-dist/`
  - `lodynest-web-spa-<ver>.tar.gz` — standalone compiled Web SPA
  - `LodyNest-<ver>-*.{dmg,zip,exe,AppImage,deb}` — LodyNest unified Desktop installers (Local + Cloud + Built-in Server, macOS arm64/x64, Windows x64, Linux x64/arm64)
  - `ghcr.io/<owner>/lodynest:<ver>` — multi-arch (`linux/amd64`, `linux/arm64`) single-container Docker image
  - `SHA256SUMS.txt` — unified checksums across every published asset

## Upstream Sync & Verification

```bash
# Verify all 5 upstream contract guards (21/21 VITE_* vars, 12 HTTP contracts, patches, 189/189 CloudApi, Web Mesh contracts)
npm run check:upstream-contracts

# Run full unit, TLS pinning, HTTPS gateway, E2EE canary, Tailscale SSRF, desktop CA & daemon tests
npm test
```

## Workspace Structure

```text
LodyNest/
├── docs/                  # Standalone guides (CLI installation & Mesh networking, EN + zh-CN)
├── packages/
│   ├── pki/               # Pure Node ASN.1 DER X.509 v3 CA/Leaf, SPKI pinning, Bootstrap URI, .mobileconfig
│   ├── runtime-env-shim/  # Vite AST shim + /runtime-env.js generator for zero-hardcode single-origin clients
│   ├── streams-gateway/   # WAL node:sqlite Durable Streams, Ed25519 JWT, LSCE v2 + Content v0 E2EE admission
│   ├── blob-edge/         # Local disk avatars, session images, 16 MiB multipart files & E2EE encrypted chunks
│   ├── tailscale-bridge/  # SSRF-guarded /preview-proxy, --verify-clients derper spec & dynamic SAN cert sync
│   ├── mesh-core/         # Canonical CBOR, Ed25519/X-Wing crypto, SPAKE2, signed control log, MeshGrant & K_session
│   ├── mesh-transport/    # Minimal RFC 6455 WS, duplex MeshFrameLink, direct peer links, E2EE WSS relay, mDNS & router
│   ├── mesh-daemon/       # Single-port 8787 Center/Peer runtime, SQLite storage, Local CLI IPC bridge & loopback adapter
│   ├── server/            # Single-origin HTTPS/WS gateway, Convex auth bridge & managed runtime supervisor
│   ├── cli/               # Unified `lodynest` CLI (`host`, `server`, `cloud`, `mesh`, `team`, `migrate`, pass-through)
│   └── convex-backend/    # Complete 31/31 namespace (189/189 fn) Convex schema, functions & Better Auth HTTP router
├── apps/
│   ├── web/               # Thin zero-edit Web SPA shell reusing ../packages/components
│   └── desktop/           # Thin Electron multi-server launcher with isolated userData & pinned CA verifier
├── deploy/                # Ready-to-use systemd, launchd, and optional thin Docker templates
└── scripts/               # Debian/Ubuntu CLI installer (`install.sh`), contract drift guards & out-of-tree builders
```
