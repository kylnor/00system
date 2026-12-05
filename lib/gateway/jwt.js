'use strict';

const crypto = require('node:crypto');

const MAX_JWT_BYTES = 16 * 1024;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const JWKS_TTL_MS = 10 * 60 * 1000;
const JWKS_REFRESH_COOLDOWN_MS = 10 * 1000;

class GatewayAuthError extends Error {
  constructor(code, message, status = 401) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

function decodeBase64Url(segment) {
  if (typeof segment !== 'string' || !segment.length || !BASE64URL.test(segment)) {
    throw new GatewayAuthError('invalid_token', 'Malformed token encoding.');
  }
  return Buffer.from(segment, 'base64url');
}

function parseJsonSegment(segment) {
  let parsed;
  try {
    parsed = JSON.parse(decodeBase64Url(segment).toString('utf8'));
  } catch {
    throw new GatewayAuthError('invalid_token', 'Malformed token JSON.');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new GatewayAuthError('invalid_token', 'Malformed token object.');
  }
  return parsed;
}

function normalizeTeamDomain(input) {
  const raw = String(input || '').trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '');
  if (!/^[a-z0-9][a-z0-9.-]{1,250}$/i.test(raw)) {
    throw new Error('Invalid Cloudflare Access team domain.');
  }
  return raw.toLowerCase();
}

function extractKeysFromJwks(jwks) {
  const byKid = new Map();
  if (!jwks || typeof jwks !== 'object') return byKid;
  if (Array.isArray(jwks.keys)) {
    for (const jwk of jwks.keys) {
      if (!jwk || typeof jwk.kid !== 'string' || !jwk.kid) continue;
      if (jwk.kty !== 'RSA') continue;
      if (jwk.alg && jwk.alg !== 'RS256') continue;
      if (jwk.use && jwk.use !== 'sig') continue;
      try {
        byKid.set(jwk.kid, crypto.createPublicKey({ key: jwk, format: 'jwk' }));
      } catch {
        // Ignore unparseable key entries; verification fails closed if kid is missing.
      }
    }
  }
  if (Array.isArray(jwks.public_certs)) {
    for (const entry of jwks.public_certs) {
      if (!entry || typeof entry.kid !== 'string' || !entry.kid || typeof entry.cert !== 'string') continue;
      if (byKid.has(entry.kid)) continue;
      try {
        byKid.set(entry.kid, crypto.createPublicKey(entry.cert));
      } catch {
        // Ignore unparseable cert entries.
      }
    }
  }
  return byKid;
}

function createAccessJwtVerifier({
  teamDomain,
  audience,
  allowedUsers,
  clockSkewSec = 5,
  now = () => Date.now(),
  jwksFetcher,
  staticJwks,
}) {
  const normalizedTeam = normalizeTeamDomain(teamDomain);
  const expectedIssuer = `https://${normalizedTeam}`;
  const certsUrl = `${expectedIssuer}/cdn-cgi/access/certs`;
  if (typeof audience !== 'string' || !audience.trim()) {
    throw new Error('Cloudflare Access audience tag is required.');
  }
  const expectedAud = audience.trim();

  const userMap = new Map();
  if (allowedUsers instanceof Map) {
    for (const [email, caller] of allowedUsers.entries()) {
      userMap.set(String(email).trim().toLowerCase(), String(caller).trim());
    }
  } else if (allowedUsers && typeof allowedUsers === 'object') {
    for (const [email, caller] of Object.entries(allowedUsers)) {
      userMap.set(String(email).trim().toLowerCase(), String(caller).trim());
    }
  }
  if (userMap.size === 0) {
    throw new Error('At least one allowed email-to-caller mapping is required.');
  }

  let cachedKeys = staticJwks ? extractKeysFromJwks(staticJwks) : new Map();
  let cachedAt = staticJwks ? now() : 0;
  let lastRefreshAttempt = 0;
  let lastFailureAt = 0;

  async function fetchJwks(force = false) {
    if (staticJwks) return cachedKeys;
    const currentMs = now();
    if (!force && cachedKeys.size > 0 && currentMs - cachedAt < JWKS_TTL_MS) {
      return cachedKeys;
    }
    if (cachedKeys.size === 0 && lastFailureAt > 0 && currentMs - lastFailureAt < JWKS_REFRESH_COOLDOWN_MS) {
      throw new GatewayAuthError('jwks_unavailable', 'Unable to verify Access signing keys.', 503);
    }
    if (force && cachedKeys.size > 0 && currentMs - lastRefreshAttempt < JWKS_REFRESH_COOLDOWN_MS) {
      return cachedKeys;
    }
    lastRefreshAttempt = currentMs;
    const loader = jwksFetcher || (async url => {
      const response = await fetch(url, {
        method: 'GET',
        headers: { accept: 'application/json' },
        signal: AbortSignal.timeout(5000),
      });
      if (!response.ok) throw new Error(`JWKS HTTP ${response.status}`);
      return response.json();
    });
    let jwks;
    try {
      jwks = await loader(certsUrl);
    } catch {
      lastFailureAt = currentMs;
      throw new GatewayAuthError('jwks_unavailable', 'Unable to verify Access signing keys.', 503);
    }
    const parsed = extractKeysFromJwks(jwks);
    if (parsed.size === 0) {
      lastFailureAt = currentMs;
      throw new GatewayAuthError('jwks_unavailable', 'No valid Access signing keys available.', 503);
    }
    lastFailureAt = 0;
    cachedKeys = parsed;
    cachedAt = currentMs;
    return cachedKeys;
  }

  async function verify(token) {
    if (typeof token !== 'string' || !token.length || Buffer.byteLength(token, 'utf8') > MAX_JWT_BYTES) {
      throw new GatewayAuthError('missing_or_invalid_token', 'Valid Access identity assertion required.');
    }
    const parts = token.split('.');
    if (parts.length !== 3) {
      throw new GatewayAuthError('invalid_token', 'Malformed Access token.');
    }
    const [headerB64, payloadB64, sigB64] = parts;
    const header = parseJsonSegment(headerB64);
    if (header.alg !== 'RS256' || typeof header.kid !== 'string' || !header.kid || header.kid.length > 256) {
      throw new GatewayAuthError('invalid_header', 'Unsupported or invalid token header.');
    }
    const payload = parseJsonSegment(payloadB64);
    const sigBytes = decodeBase64Url(sigB64);
    if (sigBytes.length < 128) {
      throw new GatewayAuthError('invalid_signature', 'Invalid token signature.');
    }

    let keys = await fetchJwks(false);
    let publicKey = keys.get(header.kid);
    if (!publicKey) {
      keys = await fetchJwks(true);
      publicKey = keys.get(header.kid);
    }
    if (!publicKey) {
      throw new GatewayAuthError('unknown_kid', 'Unknown signing key.');
    }

    const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'ascii');
    const validSig = crypto.verify('RSA-SHA256', signingInput, publicKey, sigBytes);
    if (!validSig) {
      throw new GatewayAuthError('invalid_signature', 'Signature verification failed.');
    }

    if (payload.iss !== expectedIssuer) {
      throw new GatewayAuthError('invalid_issuer', 'Token issuer mismatch.');
    }
    const audList = typeof payload.aud === 'string'
      ? [payload.aud]
      : Array.isArray(payload.aud) && payload.aud.every(item => typeof item === 'string')
        ? payload.aud
        : [];
    if (!audList.includes(expectedAud)) {
      throw new GatewayAuthError('invalid_audience', 'Token audience mismatch.');
    }

    const nowSec = Math.floor(now() / 1000);
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || nowSec >= payload.exp) {
      throw new GatewayAuthError('token_expired', 'Token has expired.');
    }
    if (payload.nbf !== undefined) {
      if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf) || nowSec < payload.nbf - clockSkewSec) {
        throw new GatewayAuthError('token_not_active', 'Token is not yet valid.');
      }
    }
    if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat) || payload.iat > nowSec + 30) {
      throw new GatewayAuthError('invalid_iat', 'Token missing valid issue timestamp.');
    }
    if (payload.type !== 'app') {
      throw new GatewayAuthError('invalid_type', 'Unsupported Access token type.');
    }
    if (typeof payload.email !== 'string' || !payload.email.trim()) {
      throw new GatewayAuthError('missing_identity', 'User email identity is required.', 403);
    }
    const email = payload.email.trim().toLowerCase();
    const caller = userMap.get(email);
    if (!caller) {
      throw new GatewayAuthError('unauthorized_user', 'Identity is not authorized.', 403);
    }

    return {
      email,
      caller,
      sub: typeof payload.sub === 'string' && payload.sub.length ? payload.sub : null,
      iat: payload.iat,
      exp: payload.exp,
      jti: typeof payload.jti === 'string' && payload.jti.length ? payload.jti : null,
    };
  }

  return { verify, certsUrl, expectedIssuer, expectedAud };
}

module.exports = { GatewayAuthError, createAccessJwtVerifier, normalizeTeamDomain };
