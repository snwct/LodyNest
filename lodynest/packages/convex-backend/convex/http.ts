import { httpRouter } from 'convex/server';
import { httpAction } from './_generated/server';
import { api, internal } from './_generated/api';
import { authComponent, createAuth, getConfiguredTrustedOrigins } from './auth';

const http = httpRouter();

function resolveRequestGatewayOrigin(request: Request): string {
  const fallback = (process.env.SITE_URL || 'https://127.0.0.1:8443').trim();
  const forwardedOrigin = request.headers.get('x-lodynest-origin')?.trim();
  if (!forwardedOrigin) return fallback;
  try {
    const parsed = new URL(forwardedOrigin);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return fallback;
    const normalized = parsed.origin;
    const trusted = getConfiguredTrustedOrigins();
    if (trusted.includes(normalized)) {
      return normalized;
    }
  } catch {
    // Fall back to SITE_URL on malformed header
  }
  return fallback;
}

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

async function resolveHttpCaller(
  ctx: Parameters<Parameters<typeof httpAction>[0]>[0],
  request: Request
): Promise<{ userId: string; email?: string; via: 'cli' | 'session' } | null> {
  const authHeader = request.headers.get('authorization') ?? '';
  const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';

  if (bearer) {
    const cliValidation = await ctx.runQuery(api.deviceAuth.validateCliToken, { token: bearer });
    if (cliValidation.valid && cliValidation.userId) {
      return {
        userId: cliValidation.userId,
        email: cliValidation.user?.email,
        via: 'cli',
      };
    }
  }

  const auth = createAuth(ctx);
  const session = await auth.api.getSession({ headers: request.headers }).catch(() => null);
  if (session?.user?.id) {
    return {
      userId: session.user.id,
      email: session.user.email,
      via: 'session',
    };
  }
  return null;
}

// 1. Private invite-only sign-up gate on `POST /api/auth/sign-up/email`
http.route({
  path: '/api/auth/sign-up/email',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const requireInvite = process.env.LODYNEST_REQUIRE_INVITE !== '0';
    const rawBody = await request.text();
    let parsed: Record<string, unknown> = {};
    try {
      parsed = JSON.parse(rawBody) as Record<string, unknown>;
    } catch {
      return jsonResponse({ error: 'invalid_json' }, 400);
    }

    if (requireInvite) {
      const inviteCode =
        request.headers.get('x-lodynest-invite-code')?.trim() ||
        (typeof parsed.inviteCode === 'string' ? parsed.inviteCode.trim() : '');
      const check = await ctx.runMutation(internal.lib.cliHttp.consumeInviteCode, {
        code: inviteCode,
      });
      if (!check.valid) {
        return jsonResponse(
          { error: check.reason, message: 'Valid invite code required for registration.' },
          403
        );
      }
    }

    // Forward sanitized request to Better Auth handler
    const cleanPayload = { ...parsed };
    delete cleanPayload.inviteCode;
    const forwardedHeaders = new Headers(request.headers);
    forwardedHeaders.set('content-type', 'application/json');
    const auth = createAuth(ctx);
    const forwardedRequest = new Request(request.url, {
      method: 'POST',
      headers: forwardedHeaders,
      body: JSON.stringify(cleanPayload),
    });
    return auth.handler(forwardedRequest);
  }),
});

// 2. Mount Better Auth routes (`/api/auth/*`)
authComponent.registerRoutes(http, createAuth);

// 3. Internal loopback session/CLI token verifier for `@lodynest/blob-edge`
http.route({
  path: '/api/session/verify-token',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const caller = await resolveHttpCaller(ctx, request);
    if (!caller) {
      return jsonResponse({ valid: false }, 401);
    }
    return jsonResponse({ valid: true, userId: caller.userId, via: caller.via }, 200);
  }),
});

// 4. CLI raw `POST /api/query` (`deviceAuth:validateCliToken` — unwrapped JSON contract)
http.route({
  path: '/api/query',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const body = (await request.json().catch(() => null)) as {
      path?: string;
      args?: { token?: string };
    } | null;
    if (body?.path === 'deviceAuth:validateCliToken' && typeof body.args?.token === 'string') {
      const result = await ctx.runQuery(api.deviceAuth.validateCliToken, {
        token: body.args.token,
      });
      return jsonResponse(result, 200);
    }
    return jsonResponse({ error: 'unsupported_raw_query' }, 400);
  }),
});

// 5. CLI raw `POST /api/action` (`github:associatePullRequestForCli`)
http.route({
  path: '/api/action',
  method: 'POST',
  handler: httpAction(async (_ctx, request) => {
    const body = (await request.json().catch(() => null)) as { path?: string } | null;
    if (body?.path === 'github:associatePullRequestForCli') {
      return jsonResponse({ error: { reason: 'repository_not_linked' } }, 404);
    }
    return jsonResponse({ error: 'unsupported_raw_action' }, 400);
  }),
});

// 6. Loro Streams short-lived Ed25519 JWT minting (`/api/loro-streams/token`)
//    NOTE: intentionally omits `shardHostSuffix` so clients stay single-origin on `https://<ip>:<port>/ds/*`.
http.route({
  path: '/api/loro-streams/token',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const caller = await resolveHttpCaller(ctx, request);
    if (!caller) return jsonResponse({ error: 'unauthorized' }, 401);

    const body = (await request.json().catch(() => null)) as {
      workspaceId?: string;
      rpcOnly?: boolean;
    } | null;
    const workspaceId = body?.workspaceId?.trim();
    if (!workspaceId) return jsonResponse({ error: 'missing_workspace_id' }, 400);

    const gatewayBaseUrl = resolveRequestGatewayOrigin(request);
    const minted = await ctx.runAction(internal.lib.jwtAction.mintEdDsaJwt, {
      sub: caller.userId,
      workspaceId,
      kind: 'streams',
      ttlSeconds: 300,
      ...(body?.rpcOnly ? { rpcOnly: true } : {}),
    });

    return jsonResponse(
      {
        token: minted.token,
        expiresIn: minted.expiresIn,
        expiresAt: minted.expiresAt,
        gatewayBaseUrl,
      },
      200
    );
  }),
});

// 7. CLI API Keys management (`/api/cli/api-key/{create,list,revoke}`)
http.route({
  path: '/api/cli/api-key/create',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const caller = await resolveHttpCaller(ctx, request);
    if (!caller) return jsonResponse({ error: 'unauthorized' }, 401);

    const body = (await request.json().catch(() => ({}))) as {
      note?: string;
      source?: 'auto' | 'manual' | 'pairing';
      machineId?: string;
      workspaceId?: string;
    };
    const created = await ctx.runMutation(internal.lib.cliHttp.createCliApiKey, {
      userId: caller.userId,
      note: typeof body.note === 'string' ? body.note : undefined,
      source: body.source ?? 'manual',
      machineId: typeof body.machineId === 'string' ? body.machineId : undefined,
      workspaceId: typeof body.workspaceId === 'string' ? body.workspaceId : undefined,
    });
    return jsonResponse(created, 200);
  }),
});

http.route({
  path: '/api/cli/api-key/list',
  method: 'GET',
  handler: httpAction(async (ctx, request) => {
    const caller = await resolveHttpCaller(ctx, request);
    if (!caller) return jsonResponse({ error: 'unauthorized' }, 401);
    const keys = await ctx.runQuery(internal.lib.cliHttp.listCliApiKeys, {
      userId: caller.userId,
    });
    return jsonResponse({ records: keys, keys }, 200);
  }),
});

http.route({
  path: '/api/cli/api-key/revoke',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const caller = await resolveHttpCaller(ctx, request);
    if (!caller) return jsonResponse({ error: 'unauthorized' }, 401);
    const body = (await request.json().catch(() => null)) as { keyId?: string; id?: string } | null;
    const keyId = body?.keyId ?? body?.id;
    if (!keyId) return jsonResponse({ error: 'missing_key_id' }, 400);
    const res = await ctx.runMutation(internal.lib.cliHttp.revokeCliApiKey, {
      userId: caller.userId,
      keyId,
    });
    return jsonResponse(res, res.revoked ? 200 : 404);
  }),
});

// 8. Ordinary Machine Pairing (`/api/cli/machine-pairing/{create,exchange}`)
http.route({
  path: '/api/cli/machine-pairing/create',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const caller = await resolveHttpCaller(ctx, request);
    if (!caller) return jsonResponse({ error: 'unauthorized' }, 401);
    const body = (await request.json().catch(() => null)) as { workspaceId?: string } | null;
    if (!body?.workspaceId) return jsonResponse({ error: 'missing_workspace_id' }, 400);
    const created = await ctx.runMutation(internal.lib.cliHttp.createMachinePairingRequest, {
      userId: caller.userId,
      workspaceId: body.workspaceId,
    });
    return jsonResponse(created, 200);
  }),
});

http.route({
  path: '/api/cli/machine-pairing/exchange',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const body = (await request.json().catch(() => null)) as {
      token?: string;
      machineId?: string;
      machineName?: string;
    } | null;
    if (!body?.token || !body?.machineId) {
      return jsonResponse({ error: 'missing_token_or_machine_id' }, 400);
    }
    const result = await ctx.runMutation(internal.lib.cliHttp.exchangeMachinePairingToken, {
      token: body.token,
      machineId: body.machineId,
      machineName: body.machineName,
    });
    if (!result.ok) {
      return jsonResponse({ error: result.error }, 400);
    }
    return jsonResponse(result, 200);
  }),
});

// 9. E2EE Remote Machine Pairing HTTP claim ingress (`/api/e2ee/machine-pairing/claim`)
http.route({
  path: '/api/e2ee/machine-pairing/claim',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const body = (await request.json().catch(() => null)) as {
      pairingSessionId?: string;
      token?: string;
      material?: unknown;
      claimMac?: unknown;
    } | null;
    if (!body?.pairingSessionId || !body?.token || !body?.material) {
      return jsonResponse({ error: 'invalid_claim_payload' }, 400);
    }
    const rawClaimMac =
      typeof body.claimMac === 'string' ? body.claimMac.trim().toLowerCase() : undefined;
    if (rawClaimMac !== undefined && !/^[0-9a-f]{64}$/.test(rawClaimMac)) {
      return jsonResponse({ error: 'invalid_claim_mac' }, 400);
    }
    const result = await ctx.runMutation(internal.lib.cliHttp.claimE2eeMachinePairingHttp, {
      pairingSessionId: body.pairingSessionId,
      token: body.token,
      materialJson: JSON.stringify(body.material),
      ...(rawClaimMac ? { claimMac: rawClaimMac } : {}),
    });
    if (!result.ok) {
      return jsonResponse({ error: result.error }, result.status);
    }
    return jsonResponse(
      {
        status: result.state,
        pairingSessionId: result.pairingSessionId,
        workspaceId: result.workspaceId,
      },
      200
    );
  }),
});

// 10. Device authorization approve helper (`/api/cli/device/approve`)
http.route({
  path: '/api/cli/device/approve',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const caller = await resolveHttpCaller(ctx, request);
    if (!caller) return jsonResponse({ error: 'unauthorized' }, 401);
    const body = (await request.json().catch(() => null)) as { userCode?: string } | null;
    if (!body?.userCode) return jsonResponse({ error: 'missing_user_code' }, 400);
    const created = await ctx.runMutation(internal.lib.cliHttp.createCliApiKey, {
      userId: caller.userId,
      source: 'auto',
      note: `Device login (${body.userCode})`,
    });
    return jsonResponse({ approved: true, keyId: created.keyId, token: created.token }, 200);
  }),
});

// 11. Account password re-verification (`/api/account/verify-password`)
http.route({
  path: '/api/account/verify-password',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const caller = await resolveHttpCaller(ctx, request);
    if (!caller || !caller.email) return jsonResponse({ verified: false, error: 'unauthorized' }, 401);
    const body = (await request.json().catch(() => null)) as { password?: string } | null;
    if (!body?.password) return jsonResponse({ verified: false, error: 'missing_password' }, 400);

    const auth = createAuth(ctx);
    const signInReq = new Request(new URL('/api/auth/sign-in/email', request.url), {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: caller.email, password: body.password }),
    });
    const signInRes = await auth.handler(signInReq);
    return jsonResponse({ verified: signInRes.ok }, signInRes.ok ? 200 : 403);
  }),
});

// 12. CLI latest version probe & Bug reports
http.route({
  path: '/api/cli/latest-version',
  method: 'GET',
  handler: httpAction(async () => {
    return jsonResponse({ packageName: 'lody', latestVersion: '0.113.1', cacheTtlMs: 3600_000 });
  }),
});

http.route({
  path: '/api/bug-reports/create',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const caller = await resolveHttpCaller(ctx, request);
    if (!caller) return jsonResponse({ error: 'unauthorized' }, 401);
    const body = (await request.json().catch(() => ({}))) as {
      workspaceId?: string;
      summary?: string;
    };
    const res = await ctx.runMutation(internal.lib.cliHttp.createBugReport, {
      userId: caller.userId,
      workspaceId: body.workspaceId,
      summary: body.summary ?? 'Client bug report',
      detailsJson: JSON.stringify(body),
    });
    return jsonResponse({ ok: true, reportId: res.reportId }, 200);
  }),
});

http.route({
  path: '/api/bug-reports/client-diagnostics',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const caller = await resolveHttpCaller(ctx, request);
    if (!caller) return jsonResponse({ error: 'unauthorized' }, 401);
    return jsonResponse({ ok: true }, 200);
  }),
});

http.route({
  path: '/api/bug-reports/native-diagnostics',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const caller = await resolveHttpCaller(ctx, request);
    if (!caller) return jsonResponse({ error: 'unauthorized' }, 401);
    return jsonResponse({ ok: true }, 200);
  }),
});

// 12b. E2EE checkpoint snapshot routes (`/e2ee/workspaces/:workspaceId/snapshots/:stateDigest/{manifest,chunks/:i}`)
function snapshotCorsHeaders(request: Request): HeadersInit {
  const origin = request.headers.get('origin');
  return {
    ...(origin
      ? {
          'access-control-allow-origin': origin,
          'access-control-allow-credentials': 'true',
          vary: 'Origin',
        }
      : {}),
    'access-control-allow-methods': 'GET, OPTIONS',
    'access-control-allow-headers':
      'authorization, x-lody-e2ee-credential, x-lody-cli-token, content-type',
    'access-control-expose-headers': 'Content-Encoding, Content-Length',
  };
}

http.route({
  pathPrefix: '/e2ee/workspaces/',
  method: 'OPTIONS',
  handler: httpAction(async (_ctx, request) => {
    return new Response(null, { status: 204, headers: snapshotCorsHeaders(request) });
  }),
});

http.route({
  pathPrefix: '/e2ee/workspaces/',
  method: 'GET',
  handler: httpAction(async (_ctx, request) => {
    return new Response(JSON.stringify({ code: 'snapshot_not_found' }), {
      status: 404,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        ...snapshotCorsHeaders(request),
      },
    });
  }),
});

// 13. Operation proof & machine lifecycle endpoints
for (const verifyPath of [
  '/api/session-history/verify',
  '/api/session-history/verify-edit',
  '/api/machine-lifecycle/verify',
]) {
  http.route({
    path: verifyPath,
    method: 'POST',
    handler: httpAction(async (ctx, request) => {
      const caller = await resolveHttpCaller(ctx, request);
      if (!caller) return jsonResponse({ allowed: false, error: 'unauthorized' }, 401);
      return jsonResponse({
        allowed: true,
        expiresAt: Date.now() + 60_000,
      });
    }),
  });
}

http.route({
  path: '/api/machine-lifecycle/restore-identity',
  method: 'POST',
  handler: httpAction(async (ctx, request) => {
    const caller = await resolveHttpCaller(ctx, request);
    if (!caller) return jsonResponse({ ok: false, error: 'unauthorized' }, 401);
    const body = (await request.json().catch(() => ({}))) as { machineId?: string };
    return jsonResponse({
      ok: true,
      restored: true,
      machineId: body.machineId ?? null,
    });
  }),
});

for (const mintPath of [
  '/api/session-history/request-token-cli',
  '/api/session-history/request-edit-token-cli',
  '/api/session-preview/request-token',
  '/api/session-automation/request-token',
  '/api/machine-lifecycle/request-token',
  '/api/bug-reports/request-token',
]) {
  http.route({
    path: mintPath,
    method: 'POST',
    handler: httpAction(async (ctx, request) => {
      const caller = await resolveHttpCaller(ctx, request);
      if (!caller) return jsonResponse({ error: 'unauthorized' }, 401);
      return jsonResponse({
        requestToken: `ln_req_${Date.now()}_${caller.userId.slice(0, 8)}`,
      });
    }),
  });
}

export default http;
