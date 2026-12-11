#!/usr/bin/env node
// Sync the aggregate connector manifest from oasm-connectors main branch
// into core-api/resources/connectors/manifest.json
// Requires Node >= 22 (global fetch).

import { mkdir, writeFile, rename, readFile } from 'node:fs/promises';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(__dirname, '..');
const DEST_DIR = join(REPO_ROOT, 'core-api', 'resources', 'connectors');
const DEST_FILE = join(DEST_DIR, 'manifest.json');
const TMP_FILE = join(DEST_DIR, 'manifest.json.tmp');
const MANIFEST_URL =
  'https://raw.githubusercontent.com/oasm-platform/oasm-connectors/refs/heads/main/manifest.json';
// MANIFEST_PATH points the sync at a local oasm-connectors checkout instead of
// the main branch: a new connector is only on main after it is merged, so
// reviewers need to sync the manifest they just generated. Unset (the default in
// CI and for everyone else), the branch is the source of truth.
const MANIFEST_PATH = process.env.MANIFEST_PATH;

// Every connector image is pinned to the digest its tag points to now, so a
// tag moved on the registry later (a compromised publisher, a re-pushed tag)
// does not change what workers run until the manifest is synced again.
// SKIP_DIGEST_PIN=1 writes the manifest without pinning (offline use only).
const SKIP_DIGEST_PIN = process.env.SKIP_DIGEST_PIN === '1';
const DIGEST_PATTERN = /@sha256:[0-9a-f]{64}$/;
const MANIFEST_ACCEPT = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json',
].join(', ');

// parseImage splits "registry/repo:tag" into the parts the registry API needs.
// A name without a registry is a Docker Hub image.
export function parseImage(image) {
  let rest = image;
  let registry = 'registry-1.docker.io';
  const slash = rest.indexOf('/');
  const first = slash === -1 ? '' : rest.slice(0, slash);
  if (first.includes('.') || first.includes(':') || first === 'localhost') {
    registry = first === 'docker.io' ? 'registry-1.docker.io' : first;
    rest = rest.slice(slash + 1);
  } else if (slash === -1) {
    rest = `library/${rest}`;
  }
  const colon = rest.lastIndexOf(':');
  if (colon === -1) return { registry, repository: rest, tag: 'latest' };
  return { registry, repository: rest.slice(0, colon), tag: rest.slice(colon + 1) };
}

// registryToken answers a registry's Bearer challenge with an anonymous token.
async function registryToken(challenge) {
  const params = Object.fromEntries(
    [...challenge.matchAll(/(\w+)="([^"]*)"/g)].map((m) => [m[1], m[2]]),
  );
  if (!params.realm) throw new Error(`unsupported auth challenge: ${challenge}`);
  const url = new URL(params.realm);
  if (params.service) url.searchParams.set('service', params.service);
  if (params.scope) url.searchParams.set('scope', params.scope);
  const res = await fetch(url);
  if (!res.ok) throw new Error(`token HTTP ${res.status} from ${url.host}`);
  const body = await res.json();
  return body.token ?? body.access_token;
}

// resolveDigest returns the digest the image's tag points to now.
async function resolveDigest(image) {
  const { registry, repository, tag } = parseImage(image);
  const url = `https://${registry}/v2/${repository}/manifests/${tag}`;
  const headers = { Accept: MANIFEST_ACCEPT };
  let res = await fetch(url, { method: 'HEAD', headers });
  if (res.status === 401) {
    const challenge = res.headers.get('www-authenticate') ?? '';
    headers.Authorization = `Bearer ${await registryToken(challenge)}`;
    res = await fetch(url, { method: 'HEAD', headers });
  }
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${image}`);
  const digest = res.headers.get('docker-content-digest');
  if (!digest || !/^sha256:[0-9a-f]{64}$/.test(digest)) {
    throw new Error(`no digest for ${image}`);
  }
  return digest;
}

// pinImages rewrites every connector image to "name:tag@sha256:...". An image
// that is already pinned keeps its digest.
async function pinImages(connectors) {
  for (const connector of connectors) {
    const image = connector.image;
    if (typeof image !== 'string' || image === '' || DIGEST_PATTERN.test(image)) {
      continue;
    }
    if (SKIP_DIGEST_PIN) {
      console.warn(`[sync-tool-manifest] WARNING: ${image} left unpinned (SKIP_DIGEST_PIN=1)`);
      continue;
    }
    let digest;
    try {
      digest = await resolveDigest(image);
    } catch (err) {
      fail(`Cannot pin ${connector.slug} (${image}) to a digest: ${err.message}`);
    }
    connector.image = `${image}@${digest}`;
    console.log(`[sync-tool-manifest] Pinned ${connector.image}`);
  }
}

function fail(message) {
  console.error(`[sync-tool-manifest] FATAL: ${message}`);
  process.exit(1);
}

// loadManifest returns the parsed manifest from MANIFEST_PATH when set, else
// over the network from the main branch.
async function loadManifest() {
  if (MANIFEST_PATH) {
    let raw;
    try {
      raw = await readFile(MANIFEST_PATH, 'utf-8');
    } catch (err) {
      fail(`Cannot read MANIFEST_PATH=${MANIFEST_PATH}: ${err.message}`);
    }
    try {
      console.log(`[sync-tool-manifest] Reading ${MANIFEST_PATH}`);
      return JSON.parse(raw);
    } catch (err) {
      fail(`MANIFEST_PATH=${MANIFEST_PATH} is not valid JSON: ${err.message}`);
    }
  }

  let res;
  try {
    res = await fetch(MANIFEST_URL);
  } catch (err) {
    fail(`Network request failed: ${err.message}`);
  }

  if (!res.ok) {
    fail(`HTTP ${res.status} ${res.statusText} from ${MANIFEST_URL}`);
  }

  try {
    return await res.json();
  } catch (err) {
    fail(`Response is not valid JSON: ${err.message}`);
  }
}

async function main() {
  // 1. Fetch manifest from GitHub (or read it locally when MANIFEST_PATH is set)
  const data = await loadManifest();

  // 2. Validate top-level shape: { generatedAt, connectors: [...] }
  if (!data || typeof data !== 'object') {
    fail('Manifest root is not an object');
  }
  if (!Array.isArray(data.connectors) || data.connectors.length === 0) {
    fail(
      'Manifest must have a "connectors" key containing a non-empty array. ' +
        `Got keys: ${Object.keys(data).join(', ')}`,
    );
  }

  // 3. Pin every image to the digest its tag points to now
  await pinImages(data.connectors);

  // 4. Ensure destination directory exists
  await mkdir(DEST_DIR, { recursive: true });

  // 5. Write atomically: tmp then rename
  const payload = JSON.stringify(data, null, 2) + '\n';
  await writeFile(TMP_FILE, payload, 'utf-8');
  await rename(TMP_FILE, DEST_FILE);

  console.log(
    `[sync-tool-manifest] Wrote ${DEST_FILE} (${data.connectors.length} connectors)`,
  );
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((err) => fail(err.message));
}
