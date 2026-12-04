'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { z } = require('zod');
const { readFile, syncDir, owned, rootPath, openRoot } = require('../vault/files');
const { withFileLock } = require('../vault/capture');
const { updateRegistrations } = require('../vault/review');
const { checked, slug } = require('../vault/schema');

const MAX_REVOCATION_BYTES = 64 * 1024;

const revocationSchema = z.object({
  schema: z.literal(1),
  revoked_all: z.boolean(),
  revoked_before: z.number().int().nonnegative().nullable(),
  revoked_emails: z.array(z.string().min(1).max(320)).max(256),
  revoked_subs: z.array(z.string().min(1).max(256)).max(256),
  updated_at: z.string().datetime({ offset: true }),
}).strict();

function defaultRevocationState(now = new Date()) {
  return {
    schema: 1,
    revoked_all: false,
    revoked_before: null,
    revoked_emails: [],
    revoked_subs: [],
    updated_at: now.toISOString(),
  };
}

function atomicWriteJson(filePath, value) {
  const dir = path.dirname(filePath);
  const tmp = path.join(dir, `.${path.basename(filePath)}.${randomUUID()}.tmp`);
  const payload = JSON.stringify(value, null, 2) + '\n';
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try {
    fs.writeFileSync(fd, payload, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    fs.renameSync(tmp, filePath);
    syncDir(dir);
  } catch (error) {
    fs.rmSync(tmp, { force: true });
    throw error;
  }
}

function initRevocationState(stateDir, now = new Date()) {
  const dir = rootPath(stateDir, true);
  const file = path.join(dir, 'revocation.json');
  return withFileLock(path.join(dir, 'revocation.lock'), () => {
    if (owned(file, 'file')) return readRevocationState(file);
    const initial = defaultRevocationState(now);
    atomicWriteJson(file, initial);
    return initial;
  }, { label: 'gateway revocation' });
}

function readRevocationState(filePath) {
  const raw = readFile(filePath, MAX_REVOCATION_BYTES);
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('Revocation state is not valid JSON.');
  }
  const checkedState = revocationSchema.safeParse(parsed);
  if (!checkedState.success) {
    throw new Error('Revocation state failed schema validation.');
  }
  return checkedState.data;
}

function isClaimsRevoked(claims, state) {
  if (!state || state.revoked_all) return true;
  if (state.revoked_before !== null && claims.iat <= state.revoked_before) return true;
  const email = String(claims.email || '').trim().toLowerCase();
  if (state.revoked_emails.some(entry => entry.trim().toLowerCase() === email)) return true;
  if (claims.sub && state.revoked_subs.includes(claims.sub)) return true;
  return false;
}

function revokeInState(filePath, { all = false, email, sub, before } = {}, now = new Date()) {
  return withFileLock(path.join(path.dirname(filePath), 'revocation.lock'), () => {
    const state = readRevocationState(filePath);
    const next = {
      schema: 1,
      revoked_all: state.revoked_all || Boolean(all),
      revoked_before: state.revoked_before,
      revoked_emails: [...state.revoked_emails],
      revoked_subs: [...state.revoked_subs],
      updated_at: now.toISOString(),
    };
    if (before !== undefined && before !== null) {
      const epoch = Number(before);
      if (!Number.isInteger(epoch) || epoch < 0) throw new Error('Invalid revoked_before epoch.');
      next.revoked_before = next.revoked_before === null ? epoch : Math.max(next.revoked_before, epoch);
    }
    if (email) {
      const normalized = String(email).trim().toLowerCase();
      if (!next.revoked_emails.includes(normalized)) next.revoked_emails.push(normalized);
    }
    if (sub) {
      const normalized = String(sub).trim();
      if (!next.revoked_subs.includes(normalized)) next.revoked_subs.push(normalized);
    }
    if (!all && !email && !sub && before === undefined) {
      next.revoked_all = true;
    }
    atomicWriteJson(filePath, checked(revocationSchema, next, 'Invalid revocation update.'));
    return next;
  }, { label: 'gateway revocation' });
}

function revokeVaultCaller(vaultRoot, callerName) {
  const caller = checked(slug, callerName, 'Invalid caller name.');
  const { root, strictPerms } = openRoot(vaultRoot);
  updateRegistrations(root, strictPerms, policy => {
    const target = policy.callers.find(entry => entry.name === caller);
    if (!target) throw new Error(`Vault caller not found: ${caller}`);
    if (target.revoked) return false;
    target.revoked = true;
    return true;
  });
  return { caller: callerName, revoked: true };
}

module.exports = {
  initRevocationState,
  readRevocationState,
  isClaimsRevoked,
  revokeInState,
  revokeVaultCaller,
  atomicWriteJson,
};
