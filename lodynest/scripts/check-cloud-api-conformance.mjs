/**
 * Upstream CloudApi Conformance Guard:
 * Parses `export type CloudApi = { ... }` from `../Lody/packages/cloud-api/src/index.ts`
 * and verifies that every Convex namespace implemented in `packages/convex-backend/convex/`
 * exports the exact function names AND kinds (`query` / `mutation` / `action`).
 */
import fs from 'node:fs';
import path from 'node:path';
import { getGitCommitShort, LODYNEST_ROOT, resolveUpstreamLodyRoot } from './lib/upstream.mjs';

const lodyRoot = resolveUpstreamLodyRoot();
const commit = getGitCommitShort(lodyRoot);
const cloudApiPath = path.join(lodyRoot, 'packages/cloud-api/src/index.ts');
const convexDir = path.join(LODYNEST_ROOT, 'packages/convex-backend/convex');

const REQUIRED_M1_NAMESPACES = null; // All upstream CloudApi namespaces are strictly required (31/31, 189/189)

/**
 * Extracts `{ [namespace]: Map<fnName, 'query' | 'mutation' | 'action'> }`
 * from `export type CloudApi = { ... };`.
 */
function parseUpstreamCloudApi(source) {
  const startMatch = source.match(/export type CloudApi\s*=\s*\{/);
  if (!startMatch || startMatch.index === undefined) {
    throw new Error('Could not locate `export type CloudApi = {` in packages/cloud-api/src/index.ts');
  }

  let idx = startMatch.index + startMatch[0].length;
  let depth = 1;
  const startIdx = idx;
  while (idx < source.length && depth > 0) {
    const ch = source[idx];
    if (ch === '{') depth++;
    else if (ch === '}') depth--;
    idx++;
  }
  const body = source.slice(startIdx, idx - 1);

  const namespaces = new Map();
  let pos = 0;
  while (pos < body.length) {
    const nsMatch = body.slice(pos).match(/(?:^|\n)\s{2}([a-zA-Z0-9_]+)\s*:\s*\{/);
    if (!nsMatch || nsMatch.index === undefined) break;
    const nsName = nsMatch[1];
    let nsCursor = pos + nsMatch.index + nsMatch[0].length;
    let nsDepth = 1;
    const nsStart = nsCursor;
    while (nsCursor < body.length && nsDepth > 0) {
      if (body[nsCursor] === '{') nsDepth++;
      else if (body[nsCursor] === '}') nsDepth--;
      nsCursor++;
    }
    const nsBody = body.slice(nsStart, nsCursor - 1);
    const fns = new Map();
    const fnRegex = /(?:^|\n|\{)\s*([a-zA-Z0-9_]+)\s*:\s*(Query|Mutation|Action)\s*</g;
    let fnMatch;
    while ((fnMatch = fnRegex.exec(nsBody)) !== null) {
      fns.set(fnMatch[1], fnMatch[2].toLowerCase());
    }
    namespaces.set(nsName, fns);
    pos = nsCursor;
  }
  return namespaces;
}

function parseImplementedConvexModule(filePath) {
  const content = fs.readFileSync(filePath, 'utf8');
  const exports = new Map();
  const exportRegex = /export\s+const\s+([a-zA-Z0-9_]+)\s*=\s*(query|mutation|action)\s*\(/g;
  let match;
  while ((match = exportRegex.exec(content)) !== null) {
    exports.set(match[1], match[2]);
  }
  return exports;
}

const upstreamSource = fs.readFileSync(cloudApiPath, 'utf8');
const upstreamNamespaces = parseUpstreamCloudApi(upstreamSource);

let totalUpstreamFns = 0;
let totalImplementedFns = 0;
let requiredFailures = 0;
const deferredNamespaces = [];

for (const [ns, expectedFns] of upstreamNamespaces.entries()) {
  totalUpstreamFns += expectedFns.size;
  const modulePath = path.join(convexDir, `${ns}.ts`);
  const exists = fs.existsSync(modulePath);
  const required = REQUIRED_M1_NAMESPACES === null || REQUIRED_M1_NAMESPACES.has(ns);

  if (!exists) {
    if (required) {
      console.error(`[check:cloud-api-conformance] MISSING REQUIRED NAMESPACE: convex/${ns}.ts`);
      requiredFailures++;
    } else {
      deferredNamespaces.push(`${ns} (${expectedFns.size} fns)`);
    }
    continue;
  }

  const implemented = parseImplementedConvexModule(modulePath);
  for (const [fnName, expectedKind] of expectedFns.entries()) {
    const actualKind = implemented.get(fnName);
    if (!actualKind) {
      console.error(
        `[check:cloud-api-conformance] MISSING FUNCTION: ${ns}.${fnName} (expected ${expectedKind})`
      );
      requiredFailures++;
    } else if (actualKind !== expectedKind) {
      console.error(
        `[check:cloud-api-conformance] KIND MISMATCH: ${ns}.${fnName} expected ${expectedKind}, got ${actualKind}`
      );
      requiredFailures++;
    } else {
      totalImplementedFns++;
    }
  }
}

if (requiredFailures > 0) {
  console.error(
    `\n[check:cloud-api-conformance] FAILED with ${requiredFailures} mismatch(es) against Lody@${commit}.`
  );
  process.exit(1);
}

console.log(
  `[check:cloud-api-conformance] OK against Lody@${commit}: ${totalImplementedFns}/${totalUpstreamFns} CloudApi functions verified across all ${upstreamNamespaces.size} upstream namespaces (0 mismatches).`
);
if (deferredNamespaces.length > 0) {
  console.log(
    `[check:cloud-api-conformance] Planned for M2/P1 (${deferredNamespaces.length} namespaces): ${deferredNamespaces.join(', ')}`
  );
}
