'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { randomBytes } = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { atomicWriteJson } = require('./revocation');

const activeDeployLocks = new Set();

const DEFAULT_API_BASE = 'https://api.cloudflare.com/client/v4';
const DEFAULT_REDIRECT_URIS = Object.freeze([
  'https://chatgpt.com/connector_platform_oauth_redirect',
  'https://chatgpt.com/connector/oauth/*',
  'https://claude.ai/api/mcp/auth_callback',
  'https://claude.com/api/mcp/auth_callback',
]);

function readScopedTokenFromEnvFile(envFilePath) {
  if (!envFilePath) throw new Error('Specify --token-env <file> with a scoped CLOUDFLARE_API_TOKEN.');
  const raw = fs.readFileSync(envFilePath, 'utf8');
  for (const line of raw.split(/\r?\n/)) {
    let trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (trimmed.startsWith('export ')) trimmed = trimmed.slice(7).trim();
    const eq = trimmed.indexOf('=');
    if (eq < 0) continue;
    const key = trimmed.slice(0, eq).trim();
    if (key === 'CLOUDFLARE_API_TOKEN') {
      const value = trimmed.slice(eq + 1).trim().replace(/^(['"])(.*)\1$/, '$2');
      if (!value) throw new Error('CLOUDFLARE_API_TOKEN is empty.');
      return value;
    }
  }
  throw new Error('CLOUDFLARE_API_TOKEN not found in env file.');
}

function validateLoopbackOriginUrl(originUrl) {
  let parsed;
  try {
    parsed = new URL(originUrl);
  } catch {
    throw new Error('Invalid probe tunnel origin URL.');
  }
  if (
    parsed.protocol !== 'http:' ||
    parsed.hostname !== '127.0.0.1' ||
    !parsed.port ||
    parsed.username ||
    parsed.password ||
    (parsed.pathname !== '/' && parsed.pathname !== '') ||
    parsed.search ||
    parsed.hash
  ) {
    throw new Error('Probe tunnel origin must be strictly http://127.0.0.1:<port>.');
  }
  const portNum = Number(parsed.port);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new Error('Invalid probe tunnel origin port.');
  }
  return `http://127.0.0.1:${portNum}`;
}

function appClaimsHostname(app, hostname) {
  const target = hostname.toLowerCase();
  const candidates = [];
  if (typeof app.domain === 'string') candidates.push(app.domain);
  if (Array.isArray(app.self_hosted_domains)) {
    for (const d of app.self_hosted_domains) {
      if (typeof d === 'string') candidates.push(d);
    }
  }
  if (Array.isArray(app.destinations)) {
    for (const dest of app.destinations) {
      if (dest && typeof dest.uri === 'string') candidates.push(dest.uri);
    }
  }
  return candidates.some(raw => {
    const clean = raw.trim().toLowerCase().replace(/^https?:\/\//, '');
    const hostPart = clean.split('/')[0];
    if (hostPart === target) return true;
    if (hostPart.startsWith('*.')) {
      const suffix = hostPart.slice(1); // ".example.com"
      return target.endsWith(suffix) && target.length > suffix.length;
    }
    return false;
  });
}

function createCloudflareClient({ token, apiBase = DEFAULT_API_BASE, fetchImpl = fetch }) {
  if (!token || typeof token !== 'string') {
    throw new Error('Scoped CLOUDFLARE_API_TOKEN is required.');
  }
  async function requestFull(method, endpoint, body) {
    const url = `${apiBase.replace(/\/+$/, '')}${endpoint}`;
    const headers = {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
    };
    const response = await fetchImpl(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(15_000),
    });
    const text = await response.text();
    let parsed;
    try {
      parsed = text ? JSON.parse(text) : {};
    } catch {
      parsed = { success: false, errors: [{ message: `Non-JSON response (${response.status})` }] };
    }
    if (!response.ok || parsed.success === false) {
      const detail = Array.isArray(parsed.errors) && parsed.errors.length
        ? parsed.errors.map(err => `${err.code ?? response.status}: ${err.message}`).join('; ')
        : `HTTP ${response.status}`;
      const error = new Error(`Cloudflare API ${method} ${endpoint} failed: ${detail}`);
      error.status = response.status;
      error.cfErrors = parsed.errors || [];
      throw error;
    }
    return parsed;
  }
  async function request(method, endpoint, body) {
    const parsed = await requestFull(method, endpoint, body);
    return parsed.result;
  }
  return { request, requestFull };
}

async function listAllAccessApps(client, accountId) {
  const all = [];
  for (let page = 1; page <= 50; page++) {
    const parsed = await client.requestFull('GET', `/accounts/${accountId}/access/apps?per_page=100&page=${page}`);
    const batch = Array.isArray(parsed.result) ? parsed.result : [];
    all.push(...batch);
    const totalPages = parsed.result_info?.total_pages;
    if (totalPages ? page >= totalPages : batch.length < 100) break;
  }
  return all;
}

function writeSecretFile0600(filePath, content) {
  const fd = fs.openSync(
    filePath,
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | fs.constants.O_NOFOLLOW,
    0o600,
  );
  try {
    fs.fchmodSync(fd, 0o600);
    fs.writeFileSync(fd, content, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

// Kernel-enforced, process-scoped exclusive lock on receipt and tunnel token paths via
// zero-byte SQLite BEGIN EXCLUSIVE (OS fcntl/flock/LockFileEx). Released automatically by
// the kernel on Ctrl-C, SIGKILL, or crash; never unlinked (no check-then-unlink races).
function reserveDeployOutputPaths(receiptPath, tunnelTokenPath) {
  const held = [];
  const release = () => {
    for (let i = held.length - 1; i >= 0; i--) {
      const { db, lockKey } = held[i];
      activeDeployLocks.delete(lockKey);
      try {
        db.exec('ROLLBACK');
      } catch {
        // Ignore rollback errors on cleanup.
      }
      try {
        db.close();
      } catch {
        // Ignore close errors on cleanup.
      }
    }
    held.length = 0;
  };
  const acquire = (target, label) => {
    if (!target) return;
    const lockPath = `${target}.deploy.lock`;
    const preStat = fs.lstatSync(lockPath, { throwIfNoEntry: false });
    if (preStat) {
      if (preStat.isSymbolicLink() || !preStat.isFile()) {
        throw new Error(`Refusing non-regular ${label} lock path: ${lockPath}.`);
      }
      if (activeDeployLocks.has(`${preStat.dev}:${preStat.ino}`)) {
        throw new Error(`Another deploy is already using ${label} path: ${target}.`);
      }
    }
    let fd;
    try {
      fd = fs.openSync(
        lockPath,
        fs.constants.O_CREAT | fs.constants.O_RDWR | (fs.constants.O_NOFOLLOW || 0),
        0o600,
      );
    } catch (err) {
      if (err && err.code === 'ELOOP') {
        throw new Error(`Refusing symlinked ${label} lock path: ${lockPath}.`);
      }
      throw err;
    }
    let openStat;
    try {
      openStat = fs.fstatSync(fd);
      if (!openStat.isFile()) {
        throw new Error(`Refusing non-regular ${label} lock path: ${lockPath}.`);
      }
    } finally {
      fs.closeSync(fd);
    }
    const lockKey = `${openStat.dev}:${openStat.ino}`;
    if (activeDeployLocks.has(lockKey)) {
      throw new Error(`Another deploy is already using ${label} path: ${target}.`);
    }
    const db = new DatabaseSync(lockPath);
    try {
      db.exec('PRAGMA busy_timeout = 0;');
      db.exec('PRAGMA journal_mode = OFF;');
      db.exec('BEGIN EXCLUSIVE');
      const postStat = fs.lstatSync(lockPath);
      if (postStat.isSymbolicLink() || !postStat.isFile() ||
          postStat.dev !== openStat.dev || postStat.ino !== openStat.ino) {
        throw new Error(`Deploy ${label} lock path changed unexpectedly: ${lockPath}.`);
      }
      activeDeployLocks.add(lockKey);
      held.push({ db, lockKey });
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch { /* ignore */ }
      try { db.close(); } catch { /* ignore */ }
      if (err && (err.errcode === 5 || /database is locked/i.test(err.message || ''))) {
        throw new Error(`Another deploy is already using ${label} path: ${target}.`);
      }
      throw err;
    }
  };
  try {
    const targets = [];
    if (receiptPath) targets.push({ target: receiptPath, label: 'receipt' });
    if (tunnelTokenPath && tunnelTokenPath !== receiptPath) {
      targets.push({ target: tunnelTokenPath, label: 'tunnel token' });
    }
    // Acquire in deterministic path order to prevent cross-process AB/BA deadlocks.
    targets.sort((a, b) => (a.target < b.target ? -1 : a.target > b.target ? 1 : 0));
    for (const item of targets) acquire(item.target, item.label);
    if (receiptPath) {
      let st;
      try {
        st = fs.lstatSync(receiptPath);
      } catch (err) {
        if (!err || err.code !== 'ENOENT') throw err;
        st = null;
      }
      if (st) {
        if (!st.isFile()) {
          throw new Error(`Refusing to overwrite non-regular receipt path: ${receiptPath}.`);
        }
        let existing;
        try {
          existing = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
        } catch {
          throw new Error(`Refusing to overwrite unreadable receipt: ${receiptPath}. Tear down the existing deployment or choose a new --receipt path.`);
        }
        if (!existing || existing.torn_down !== true) {
          throw new Error(`Refusing to overwrite live receipt: ${receiptPath}. Tear down the existing deployment first or choose a new --receipt path.`);
        }
      }
    }
    if (tunnelTokenPath) {
      let st;
      try {
        st = fs.lstatSync(tunnelTokenPath);
      } catch (err) {
        if (!err || err.code !== 'ENOENT') throw err;
        st = null;
      }
      if (st) {
        if (!st.isFile()) {
          throw new Error(`Refusing to overwrite non-regular tunnel token path: ${tunnelTokenPath}.`);
        }
        if (st.size > 0) {
          throw new Error(`Refusing to overwrite non-empty tunnel token file: ${tunnelTokenPath}.`);
        }
      }
    }
    return release;
  } catch (err) {
    release();
    throw err;
  }
}

function canonicalOutputPath(filePath) {
  const real = fs.realpathSync.native || fs.realpathSync;
  if (filePath.endsWith('/') || (path.sep !== '/' && filePath.endsWith(path.sep))) {
    throw new Error(`Refusing non-regular output path: ${filePath}.`);
  }
  const base = path.basename(filePath);
  if (!base || base === '.' || base === '..') {
    throw new Error(`Refusing non-regular output path: ${filePath}.`);
  }
  return path.join(real(path.dirname(filePath)), base);
}

function saveReceipt(receiptPath, receipt) {
  if (receiptPath) atomicWriteJson(receiptPath, receipt);
}

function realpathAllowMissing(target) {
  try {
    return fs.realpathSync(target);
  } catch (error) {
    if (error.code !== 'ENOENT' || fs.lstatSync(target, { throwIfNoEntry: false })?.isSymbolicLink()) {
      throw error;
    }
    // Output files may not be written yet. Resolve their existing ancestors.
    return path.join(realpathAllowMissing(path.dirname(target)), path.basename(target));
  }
}

function isPathWithinDir(filePath, dirPath) {
  const file = path.resolve(filePath);
  const dir = path.resolve(dirPath);
  const contains = (parent, child) =>
    child === parent || child.startsWith(parent.endsWith(path.sep) ? parent : parent + path.sep);
  return contains(dir, file) || contains(realpathAllowMissing(dir), realpathAllowMissing(file));
}

async function deployProbeResources({
  client,
  zoneName,
  hostname,
  tunnelName,
  originUrl,
  allowedEmail,
  receiptPath,
  tunnelTokenPath,
  stateDir,
  live = false,
  expiresAt,
  redirectUris = DEFAULT_REDIRECT_URIS,
}) {
  const now = Date.now();
  const deadline = expiresAt === undefined
    ? (live ? null : now + 72 * 3600 * 1000)
    : Date.parse(expiresAt);
  if (deadline !== null && (!Number.isFinite(deadline) || deadline <= now)) {
    throw new Error('Specify a future ISO timestamp for --expires-at.');
  }
  if (!Array.isArray(redirectUris) || !redirectUris.length || redirectUris.some(uri => {
    try {
      const target = new URL(uri);
      return target.protocol !== 'https:' || target.username || target.password || target.hash || /\s/.test(uri);
    } catch {
      return true;
    }
  })) {
    throw new Error('Each --redirect-uri must be an HTTPS callback URL.');
  }
  const normalizedZone = String(zoneName || '').trim().toLowerCase();
  const normalizedHost = String(hostname || '').trim().toLowerCase();
  if (!normalizedHost.endsWith(`.${normalizedZone}`)) {
    throw new Error(`Hostname ${hostname} must be a subdomain of ${zoneName}.`);
  }
  const normalizedOrigin = validateLoopbackOriginUrl(originUrl);
  const resolvedReceiptPath = receiptPath ? canonicalOutputPath(receiptPath) : receiptPath;
  const resolvedTokenPath = tunnelTokenPath ? canonicalOutputPath(tunnelTokenPath) : tunnelTokenPath;
  if (resolvedTokenPath && stateDir && isPathWithinDir(resolvedTokenPath, stateDir)) {
    throw new Error('Tunnel token file must not live inside the sandbox-mounted state directory.');
  }
  const releaseLocks = reserveDeployOutputPaths(resolvedReceiptPath, resolvedTokenPath);
  receiptPath = resolvedReceiptPath;
  tunnelTokenPath = resolvedTokenPath;
  try {
    // 1. Discover zone, account, Access org, and existing one-time-PIN IdP (read-only).
  const zones = await client.request('GET', `/zones?name=${encodeURIComponent(normalizedZone)}`);
  const zone = Array.isArray(zones) ? zones.find(z => z.name === normalizedZone) : null;
  if (!zone) throw new Error(`Cloudflare zone not found: ${normalizedZone}`);
  const zoneId = zone.id;
  const accountId = zone.account.id;

  const org = await client.request('GET', `/accounts/${accountId}/access/organizations`);
  const teamDomain = org.auth_domain;
  if (!teamDomain) throw new Error('Cloudflare Access organization auth_domain unavailable.');

  const idps = await client.request('GET', `/accounts/${accountId}/access/identity_providers`);
  const otpIdp = (Array.isArray(idps) ? idps : []).find(item => item.type === 'onetimepin');
  if (!otpIdp) throw new Error('Existing Cloudflare Access onetimepin IdP not found.');

  // 2. Gate 4 check: refuse to collide with or edit any existing DNS record, Access app, or Tunnel.
  const existingDns = await client.request(
    'GET',
    `/zones/${zoneId}/dns_records?name=${encodeURIComponent(normalizedHost)}`,
  );
  if (Array.isArray(existingDns) && existingDns.length > 0) {
    throw new Error(`Refusing to modify existing DNS record for ${normalizedHost}.`);
  }
  const existingApps = await listAllAccessApps(client, accountId);
  if (existingApps.some(app => appClaimsHostname(app, normalizedHost))) {
    throw new Error(`Refusing to modify existing Access app for ${normalizedHost}.`);
  }
  const existingTunnels = await client.request(
    'GET',
    `/accounts/${accountId}/cfd_tunnel?is_deleted=false&name=${encodeURIComponent(tunnelName)}`,
  );
  if (Array.isArray(existingTunnels) && existingTunnels.length > 0) {
    throw new Error(`Refusing to reuse existing tunnel named ${tunnelName}.`);
  }

  const normalizedEmail = allowedEmail.trim().toLowerCase();
  const created = {
    schema: 1,
    account_id: accountId,
    zone_id: zoneId,
    zone_name: normalizedZone,
    hostname: normalizedHost,
    team_domain: teamDomain,
    origin_url: normalizedOrigin,
    allowed_email: normalizedEmail,
    tunnel_name: tunnelName,
    idp_id: otpIdp.id,
    access_app_id: null,
    access_aud: null,
    access_policy_id: null,
    tunnel_id: null,
    dns_record_id: null,
    torn_down: false,
    created_at: new Date().toISOString(),
    expires_at: deadline === null ? null : new Date(deadline).toISOString(),
  };

  // Preflight local output paths BEFORE the first POST so an unwritable receipt or token path creates nothing.
  saveReceipt(receiptPath, created);
  if (tunnelTokenPath) {
    writeSecretFile0600(tunnelTokenPath, '');
  }

  try {
    // 3. Gate 5 order: create Cloudflare Access app + single-user policy + enable Managed OAuth
    // BEFORE any Tunnel or DNS record exists. Persist receipt after EVERY create so nothing orphans silently.
    const oauthConfig = {
      enabled: true,
      dynamic_client_registration: {
        enabled: true,
        allow_any_on_localhost: false,
        allow_any_on_loopback: false,
        allowed_uris: redirectUris,
      },
      grant: {
        access_token_lifetime: '5m',
        session_duration: '24h',
      },
    };
    const appPayload = {
      name: `00system Memory Gateway (${normalizedHost})`,
      domain: normalizedHost,
      type: 'self_hosted',
      session_duration: '1h',
      allowed_idps: [otpIdp.id],
      auto_redirect_to_identity: true,
    };
    let app = await client.request('POST', `/accounts/${accountId}/access/apps`, appPayload);
    created.access_app_id = app.id;
    created.access_aud = app.aud;
    saveReceipt(receiptPath, created);

    // Attach single-user allow policy before enabling OAuth or creating Tunnel/DNS.
    const policy = await client.request('POST', `/accounts/${accountId}/access/apps/${app.id}/policies`, {
      name: '00system memory owner',
      decision: 'allow',
      precedence: 1,
      include: [{ email: { email: normalizedEmail } }],
    });
    created.access_policy_id = policy.id;
    saveReceipt(receiptPath, created);

    // GET current app representation (including attached policies), then PUT with Managed OAuth enabled.
    const currentApp = await client.request('GET', `/accounts/${accountId}/access/apps/${app.id}`);
    app = await client.request('PUT', `/accounts/${accountId}/access/apps/${app.id}`, {
      ...currentApp,
      oauth_configuration: oauthConfig,
    });
    if (!app.oauth_configuration || app.oauth_configuration.enabled !== true) {
      throw new Error('Managed OAuth could not be enabled on the Access application.');
    }

    // Re-read policies and assert single-user allow policy survived the PUT intact.
    const verifiedPolicies = await client.request('GET', `/accounts/${accountId}/access/apps/${app.id}/policies`);
    const hasExpectedAllowPolicy = Array.isArray(verifiedPolicies) &&
      verifiedPolicies.length === 1 &&
      verifiedPolicies[0].decision === 'allow' &&
      Array.isArray(verifiedPolicies[0].include) &&
      verifiedPolicies[0].include.length === 1 &&
      verifiedPolicies[0].include[0]?.email?.email?.toLowerCase() === normalizedEmail;
    if (!hasExpectedAllowPolicy) {
      throw new Error('Access app policy verification failed after enabling Managed OAuth.');
    }

    // 4. Create dedicated named Cloudflare Tunnel (no edits to existing tunnels).
    const tunnelSecret = randomBytes(32).toString('base64');
    const tunnel = await client.request('POST', `/accounts/${accountId}/cfd_tunnel`, {
      name: tunnelName,
      config_src: 'cloudflare',
      tunnel_secret: tunnelSecret,
    });
    created.tunnel_id = tunnel.id;
    saveReceipt(receiptPath, created);

    await client.request('PUT', `/accounts/${accountId}/cfd_tunnel/${tunnel.id}/configurations`, {
      config: {
        ingress: [
          { hostname: normalizedHost, service: normalizedOrigin },
          { service: 'http_status:404' },
        ],
      },
    });

    const tunnelToken = await client.request('GET', `/accounts/${accountId}/cfd_tunnel/${tunnel.id}/token`);
    if (typeof tunnelToken !== 'string' || !tunnelToken.length) {
      throw new Error('Failed to obtain Cloudflare Tunnel token.');
    }

    if (tunnelTokenPath) {
      writeSecretFile0600(tunnelTokenPath, tunnelToken + '\n');
    }
    saveReceipt(receiptPath, created);

    return { receipt: created, tunnelToken };
  } catch (error) {
    // Guard receipt persistence so a write error NEVER skips rollback or drops surviving resource IDs.
    let receiptError = null;
    try {
      saveReceipt(receiptPath, created);
    } catch (saveErr) {
      receiptError = saveErr.message;
    }
    const rollback = await teardownProbeResources({
      client,
      receipt: created,
      receiptPath,
      throwOnError: false,
    });
    if (rollback.errors.length > 0 || receiptError) {
      const parts = rollback.errors.map(e => `${e.resource}(${e.id}): ${e.message}`);
      if (receiptError) parts.push(`receipt(${receiptPath}): ${receiptError}`);
      const combined = new Error(
        `${error.message} | Rollback incomplete; remaining resources: ${parts.join('; ')}`,
      );
      combined.cause = error;
      combined.rollback = rollback;
      throw combined;
    }
    throw error;
  }
  } finally {
    releaseLocks();
  }
}

async function createProbeDns({ client, receipt, receiptPath }) {
  if (receipt.torn_down) {
    throw new Error('Cannot create DNS from a torn-down receipt.');
  }
  if (!receipt.access_app_id || !receipt.access_policy_id || !receipt.tunnel_id) {
    throw new Error('Cannot create DNS before Access app, policy, and tunnel exist.');
  }
  if (receipt.dns_record_id) return receipt;

  // Re-verify Access app, Managed OAuth, and single-user policy are still live right before publishing DNS.
  const app = await client.request('GET', `/accounts/${receipt.account_id}/access/apps/${receipt.access_app_id}`);
  if (!app.oauth_configuration || app.oauth_configuration.enabled !== true) {
    throw new Error('Refusing to create DNS: Access Managed OAuth is not enabled.');
  }
  const policies = await client.request('GET', `/accounts/${receipt.account_id}/access/apps/${receipt.access_app_id}/policies`);
  const hasExpectedAllowPolicy = Array.isArray(policies) &&
    policies.length === 1 &&
    policies[0].decision === 'allow' &&
    Array.isArray(policies[0].include) &&
    policies[0].include.length === 1 &&
    policies[0].include[0]?.email?.email?.toLowerCase() === receipt.allowed_email;
  if (!hasExpectedAllowPolicy) {
    throw new Error('Refusing to create DNS: single-user Access policy check failed.');
  }

  const existingDns = await client.request(
    'GET',
    `/zones/${receipt.zone_id}/dns_records?name=${encodeURIComponent(receipt.hostname)}`,
  );
  if (Array.isArray(existingDns) && existingDns.length > 0) {
    throw new Error(`Refusing to modify existing DNS record for ${receipt.hostname}.`);
  }

  const dns = await client.request('POST', `/zones/${receipt.zone_id}/dns_records`, {
    type: 'CNAME',
    name: receipt.hostname,
    content: `${receipt.tunnel_id}.cfargotunnel.com`,
    proxied: true,
    ttl: 1,
    comment: receipt.expires_at
      ? `00system gateway (teardown by ${receipt.expires_at})`
      : '00system live memory gateway',
  });
  const updated = { ...receipt, dns_record_id: dns.id };
  saveReceipt(receiptPath, updated);
  return updated;
}

async function revokeEdgeTokens({ client, receipt }) {
  if (!receipt.account_id || !receipt.access_app_id) {
    throw new Error('Missing Access app identifiers in receipt.');
  }
  await client.request('POST', `/accounts/${receipt.account_id}/access/apps/${receipt.access_app_id}/revoke_tokens`);
  return { revoked: true, access_app_id: receipt.access_app_id };
}

async function teardownProbeResources({ client, receipt, receiptPath, throwOnError = true }) {
  const results = { dns: 'skipped', revoke_tokens: 'skipped', access_app: 'skipped', tunnel: 'skipped', warnings: [], errors: [] };
  const updated = { ...receipt };
  let dnsLookupFailed = false;

  // 1. Delete DNS first (if recorded, or discover orphaned CNAME for our exact tunnel if response was lost).
  if (receipt.zone_id && receipt.hostname) {
    let dnsId = receipt.dns_record_id;
    if (!dnsId && receipt.tunnel_id) {
      try {
        const records = await client.request(
          'GET',
          `/zones/${receipt.zone_id}/dns_records?name=${encodeURIComponent(receipt.hostname)}`,
        );
        const ownedCname = (Array.isArray(records) ? records : []).find(
          r => r.type === 'CNAME' && r.content === `${receipt.tunnel_id}.cfargotunnel.com`,
        );
        if (ownedCname) dnsId = ownedCname.id;
      } catch (error) {
        dnsLookupFailed = true;
        results.dns = 'lookup_failed';
        results.errors.push({ resource: 'dns_lookup', id: receipt.hostname, message: error.message });
      }
    }
    if (dnsId) {
      try {
        await client.request('DELETE', `/zones/${receipt.zone_id}/dns_records/${dnsId}`);
        results.dns = 'deleted';
        updated.dns_record_id = null;
      } catch (error) {
        if (error.status === 404) {
          results.dns = 'already_absent';
          updated.dns_record_id = null;
        } else {
          results.dns = 'failed';
          results.errors.push({ resource: 'dns_record', id: dnsId, message: error.message });
        }
      }
    }
  }

  const dnsMayBeLive = results.dns === 'failed' || dnsLookupFailed;

  // 2. Always revoke Access tokens; delete the Access app ONLY when DNS is confirmed absent
  // so the edge authentication wall is never removed while the public hostname still resolves.
  if (receipt.account_id && receipt.access_app_id) {
    try {
      await client.request('POST', `/accounts/${receipt.account_id}/access/apps/${receipt.access_app_id}/revoke_tokens`);
      results.revoke_tokens = 'revoked';
    } catch (error) {
      if (error.status === 404) {
        results.revoke_tokens = 'already_absent';
      } else {
        results.revoke_tokens = 'failed';
        results.warnings.push({
          resource: 'revoke_tokens',
          id: receipt.access_app_id,
          message: `Edge sessions (up to 24h) may outlive teardown: ${error.message}`,
        });
      }
    }
    if (dnsMayBeLive) {
      results.access_app = 'retained_while_dns_live';
      results.errors.push({
        resource: 'access_app',
        id: receipt.access_app_id,
        message: 'Retained Access app while DNS may still be live.',
      });
    } else {
      try {
        await client.request('DELETE', `/accounts/${receipt.account_id}/access/apps/${receipt.access_app_id}`);
        results.access_app = 'deleted';
        updated.access_app_id = null;
        updated.access_policy_id = null;
      } catch (error) {
        if (error.status === 404) {
          results.access_app = 'already_absent';
          updated.access_app_id = null;
          updated.access_policy_id = null;
        } else {
          results.access_app = 'failed';
          results.errors.push({ resource: 'access_app', id: receipt.access_app_id, message: error.message });
        }
      }
    }
  }

  // 3. Clean tunnel connections and delete dedicated Tunnel.
  // If DNS lookup failed, still drop active connections, but retain tunnel_id in the receipt
  // so a retry can still identify and delete an orphaned CNAME pointing at this tunnel.
  if (receipt.account_id && receipt.tunnel_id) {
    try {
      await client.request('DELETE', `/accounts/${receipt.account_id}/cfd_tunnel/${receipt.tunnel_id}/connections`).catch(() => {});
      await client.request('DELETE', `/accounts/${receipt.account_id}/cfd_tunnel/${receipt.tunnel_id}`);
      results.tunnel = 'deleted';
      if (!dnsLookupFailed) {
        updated.tunnel_id = null;
      }
    } catch (error) {
      if (error.status === 404) {
        results.tunnel = 'already_absent';
        if (!dnsLookupFailed) {
          updated.tunnel_id = null;
        }
      } else {
        results.tunnel = 'failed';
        results.errors.push({ resource: 'tunnel', id: receipt.tunnel_id, message: error.message });
      }
    }
  }

  if (results.errors.length === 0) {
    updated.torn_down = true;
  }
  try {
    saveReceipt(receiptPath, updated);
  } catch (saveErr) {
    results.errors.push({ resource: 'receipt', id: String(receiptPath), message: saveErr.message });
  }

  if (throwOnError && results.errors.length > 0) {
    const details = results.errors.map(e => `${e.resource}(${e.id}): ${e.message}`).join('; ');
    const warnSuffix = results.warnings.length > 0
      ? `; warnings: ${results.warnings.map(w => `${w.resource}(${w.id}): ${w.message}`).join('; ')}`
      : '';
    const error = new Error(`Teardown incomplete; remaining resources: ${details}${warnSuffix}`);
    error.results = results;
    throw error;
  }
  return results;
}

module.exports = {
  DEFAULT_REDIRECT_URIS,
  isPathWithinDir,
  readScopedTokenFromEnvFile,
  validateLoopbackOriginUrl,
  createCloudflareClient,
  deployProbeResources,
  createProbeDns,
  revokeEdgeTokens,
  teardownProbeResources,
};
