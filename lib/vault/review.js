'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { VaultError, hash, decode, encode, credential, registrations, checked, slug } = require('./schema');
const { MAX_FILE, readFile, confinedPath, ensureDir, owned, publish, openRoot } = require('./files');

const codeLength = 20;
const revisionRoot = 'atlas/revisions';

function policyAt(root, strictPerms = false) {
  return checked(
    registrations,
    JSON.parse(readFile(confinedPath(root, 'crew/registrations.json', strictPerms), MAX_FILE, strictPerms)),
    'Invalid local caller registrations.',
  );
}

function updateRegistrations(root, strictPerms, update) {
  const { withFileLock } = require('./capture');
  const runtime = path.join(root, '.00system');
  return withFileLock(path.join(runtime, 'registrations.lock'), () => {
    const policy = policyAt(root, strictPerms);
    if (!update(policy)) return false;
    checked(registrations, policy, 'Invalid updated caller registrations.');
    const target = confinedPath(root, 'crew/registrations.json', strictPerms);
    publish(runtime, target, JSON.stringify(policy, null, 2) + '\n', true);
    return true;
  }, { label: 'caller registrations' });
}

function bodyOf(doc) {
  return doc.lines.slice(doc.bodyAt + 1, -1).join('\n');
}

function revisionText(doc) {
  return doc.lines.filter((line, index) => index >= doc.bodyAt || !line.startsWith('approval: ')).join('\n');
}

function approvalCode(revision) {
  return revision.slice(0, codeLength);
}

function verifyReview(doc, evidence, policy, mode = 'either', vaultMode = 'local') {
  const { approval, trust_tier: tier } = doc.metadata;
  if (!approval || !policy.owner || approval.actor !== policy.owner ||
      approval.revision !== hash(revisionText(doc))) {
    throw new VaultError('Reviewed record does not match its owner approval or revision digest.');
  }
  // Strict vaults require ed25519_attested provenance on both the reviewed record and its live signed approval evidence.
  if (vaultMode === 'strict' && tier !== 'ed25519_attested') {
    throw new VaultError('Strict reviewed record requires ed25519_attested trust_tier.');
  }
  // Local owner CLI approval is valid only in local vaults when trust_tier === 'owner_cli'.
  if (vaultMode !== 'strict' && tier === 'owner_cli' && !approval.evidence) {
    if (!approval.approved_at) throw new VaultError('Owner CLI approval requires approved_at timestamp.');
    return;
  }
  if (!approval.evidence || !approval.evidence_version) {
    throw new VaultError('Strict reviewed record requires signed or imported approval evidence.');
  }
  const proof = evidence.get(approval.evidence);
  if (!proof || proof.version !== approval.evidence_version || proof.metadata.scope !== 'sources' ||
      proof.metadata.status !== 'active') {
    throw new VaultError('Reviewed record has missing or changed approval evidence.');
  }
  const meta = proof.metadata;
  const hookCaller = policy.callers.find(caller => caller.name === meta.captured_by);
  const writer = hookCaller?.writer;
  // Require a pinned Ed25519 public key AND signed attestation on live owner approval evidence.
  const hasVerifiedAttestation = Boolean(
    hookCaller?.hook?.public_key &&
    meta.attestation &&
    (vaultMode === 'strict'
      ? meta.trust_tier === 'ed25519_attested'
      : (meta.trust_tier === 'ed25519_attested' || meta.trust_tier === undefined)),
  );
  const live = hasVerifiedAttestation &&
    meta.authority === 'user_statement' && meta.author.role === 'user' &&
    meta.author.id === policy.owner && writer?.channel === 'hook' &&
    writer.author.id === policy.owner && writer.authority === 'user_statement' &&
    bodyOf(proof) === `APPROVE ${approvalCode(approval.revision)}`;
  // Imported approval evidence is accepted only in non-strict local vaults; strict mode requires live ed25519_attested proof.
  const imported = vaultMode !== 'strict' &&
    meta.authority === 'imported_evidence' && meta.author.role === 'import' &&
    !meta.captured_by && meta.sources.length > 0 && meta.approved_revision === approval.revision &&
    bodyOf(proof) === `APPROVED ${policy.owner} ${approval.revision}`;
  const allowed = mode === 'live' ? live : mode === 'import' ? imported : live || imported;
  if (!allowed) throw new VaultError('Approval evidence lacks a valid signed owner statement or imported approval artifact.');
}

function prepareReview(file) {
  const raw = readFile(file);
  const marker = raw.indexOf('\n---\n', 4);
  if (marker < 0) throw new VaultError('Invalid review candidate.');
  const placeholder = `\napproval: ${JSON.stringify({
    actor: 'placeholder',
    evidence: 'placeholder',
    revision: '0'.repeat(64),
    evidence_version: '0'.repeat(64),
  })}`;
  const doc = decode(raw.slice(0, marker) + placeholder + raw.slice(marker));
  if (doc.metadata.authority !== 'reviewed' || credential.test(raw)) {
    throw new VaultError('Invalid review candidate or possible credential.');
  }
  const revision = hash(raw);
  return { raw, marker, doc, revision, code: approvalCode(revision) };
}

function sealReview(candidate, actor, proof) {
  const { raw, marker, revision } = candidate;
  const approval = { actor, evidence: proof.metadata.id, revision, evidence_version: proof.version };
  const sealed = raw.slice(0, marker) + `\napproval: ${JSON.stringify(approval)}` + raw.slice(marker);
  return { sealed, doc: decode(sealed) };
}

function slugify(value) {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64) || 'record';
}

function parsePlainOrFrontmatter(raw, fallbackTitle, fallbackKind) {
  const normalized = raw.replace(/\r\n/g, '\n');
  if (normalized.startsWith('---\n')) {
    const end = normalized.indexOf('\n---\n', 4);
    if (end > 0) {
      const meta = Object.create(null);
      let ok = true;
      for (const line of normalized.slice(4, end).split('\n')) {
        const match = /^([a-z_]+): (.+)$/.exec(line);
        if (!match) { ok = false; break; }
        try {
          meta[match[1]] = JSON.parse(match[2]);
        } catch {
          meta[match[1]] = match[2].trim();
        }
      }
      if (ok) {
        const body = normalized.slice(end + 5).replace(/\n+$/, '');
        return { meta, body };
      }
    }
  }
  const heading = /^#\s+(.+)$/m.exec(normalized);
  return {
    meta: {
      title: heading ? heading[1].trim() : fallbackTitle,
      kind: fallbackKind,
    },
    body: normalized.replace(/\n+$/, ''),
  };
}

// Pure atomic filesystem approval - NEVER opens SQLite.
function approveLocal(rootInput, targetOrId, options = {}) {
  const { root, meta: vaultMeta, strictPerms } = openRoot(rootInput);
  if (vaultMeta.mode === 'strict') {
    throw new VaultError('Strict vault requires signed `promote --proposal --evidence`.');
  }
  const policy = policyAt(root, strictPerms);
  const owner = checked(slug, options.owner || policy.owner || 'owner', 'Invalid owner ID.');
  const { snapshot, loadRecord } = require('./store');

  let sourceDoc = null;
  let sourcePath = null;
  let parsed;

  const maybePath = path.isAbsolute(targetOrId) ? targetOrId : path.resolve(targetOrId);
  if (fs.existsSync(maybePath) && fs.lstatSync(maybePath).isFile()) {
    const raw = readFile(maybePath);
    if (credential.test(raw)) throw new VaultError('Possible credential in candidate. Nothing written.');
    sourcePath = maybePath;
    parsed = parsePlainOrFrontmatter(raw, path.basename(maybePath, path.extname(maybePath)), options.kind || 'decision');
  } else {
    const scan = snapshot(root, ['sources', 'atlas'], policy, false, vaultMeta.mode, strictPerms);
    sourceDoc = scan.records.get(targetOrId);
    if (!sourceDoc) throw new VaultError(`Draft or candidate file not found: ${targetOrId}`);
    const body = bodyOf(sourceDoc);
    if (credential.test(body)) throw new VaultError('Possible credential in source record. Nothing written.');
    parsed = {
      meta: { ...sourceDoc.metadata },
      body,
    };
  }

  const targetKind = options.kind ||
    (parsed.meta.kind === 'decision_draft' ? 'decision' : parsed.meta.kind) ||
    'decision';
  const recordId = options.id ||
    (sourceDoc && sourceDoc.metadata.scope === 'sources' && sourceDoc.metadata.id.startsWith('e-')
      ? slugify(parsed.meta.title || targetOrId)
      : (parsed.meta.id || slugify(parsed.meta.title || path.basename(sourcePath || targetOrId, '.md'))));

  const title = options.title || parsed.meta.title || recordId;
  const rationale = options.rationale || parsed.meta.rationale ||
    (targetKind === 'decision' ? 'Owner approved via 00system memory approve.' : undefined);
  const sources = Array.isArray(parsed.meta.sources) ? [...parsed.meta.sources] : [];
  if (sourceDoc && !sources.includes(`vault:${sourceDoc.metadata.id}`)) {
    sources.push(`vault:${sourceDoc.metadata.id}`);
  }

  const subdir = targetKind === 'decision' ? 'decisions' : targetKind === 'project' ? 'projects' : '';
  const baseRelative = subdir ? `atlas/${subdir}/${recordId}.md` : `atlas/${recordId}.md`;
  if (subdir) ensureDir(root, `atlas/${subdir}`, strictPerms);

  const existingScan = snapshot(root, ['atlas'], policy, true, vaultMeta.mode, strictPerms);
  const pending = existingScan.interrupted.get(recordId);
  const prior = pending ? pending.current : existingScan.records.get(recordId);
  if (existingScan.duplicates.has(recordId) && !pending) {
    throw new VaultError(`Reviewed record ${recordId} has an unresolved duplicate or broken revision chain.`);
  }
  const previousRevision = prior ? prior.version : undefined;

  // Resume an approval that crashed after writing <prev>.md but before writing <prev>.head.
  if (pending?.missingMarker && pending.successor) {
    const succMeta = pending.successor.metadata;
    const succBody = bodyOf(pending.successor);
    const sameContent =
      succMeta.kind === targetKind &&
      succMeta.title === title &&
      succBody === parsed.body &&
      (succMeta.rationale ?? undefined) === (rationale ?? undefined) &&
      (succMeta.project ?? undefined) === ((options.project || parsed.meta.project) ?? undefined) &&
      (succMeta.revisit_if ?? undefined) === ((options.revisitIf || parsed.meta.revisit_if) ?? undefined) &&
      JSON.stringify(succMeta.sources || []) === JSON.stringify(sources);
    if (!sameContent) {
      throw new VaultError('An interrupted approval wrote a different successor without its .head marker; resume with the same candidate or repair the chain.');
    }
    const runtime = path.join(root, '.00system');
    const markerAbs = confinedPath(root, `${revisionRoot}/${recordId}/${previousRevision}.head`, strictPerms);
    const expectedMarker = pending.version + '\n';
    publish(runtime, markerAbs, expectedMarker, false);
    if (readFile(markerAbs, 65, strictPerms) !== expectedMarker) {
      throw new VaultError('Concurrent approval wrote a different revision marker.');
    }
    return {
      state: 'approved',
      receipt: `Recorded as ${recordId}`,
      id: recordId,
      path: prior.path,
      storage_path: pending.storagePath,
      version: pending.version,
      previous_revision: previousRevision,
      trust_tier: succMeta.trust_tier || 'owner_cli',
      source_channel: succMeta.source_channel || 'cli_manual',
      actor: succMeta.approval?.actor || owner,
      approved_at: succMeta.approval?.approved_at || succMeta.recorded_at,
    };
  }

  const now = options.approvedAt || new Date().toISOString();
  const baseMetadata = {
    schema: 1,
    id: recordId,
    kind: targetKind,
    status: 'active',
    scope: 'atlas',
    author: { id: owner, role: 'user' },
    authority: 'reviewed',
    source_channel: 'cli_manual',
    trust_tier: 'owner_cli',
    recorded_at: now,
    event_at: parsed.meta.event_at ?? now,
    title,
    sources,
    project: options.project || parsed.meta.project,
    aliases: parsed.meta.aliases,
    previous_revision: previousRevision,
    rationale,
    revisit_if: options.revisitIf || parsed.meta.revisit_if,
  };

  const preSeal = encode(baseMetadata, parsed.body);
  const revision = hash(preSeal);
  const finalMetadata = {
    ...baseMetadata,
    approval: {
      actor: owner,
      revision,
      approved_at: now,
    },
  };
  const sealed = encode(finalMetadata, parsed.body);
  if (Buffer.byteLength(sealed) > MAX_FILE) {
    throw new VaultError('Approved record exceeds the vault file size limit.');
  }
  decode(sealed);

  const version = hash(sealed);
  const runtime = path.join(root, '.00system');
  let targetRelative = baseRelative;

  let markerAbs = null;
  let expectedMarker = null;

  if (previousRevision) {
    if (prior.metadata.kind !== targetKind) {
      throw new VaultError(`Existing reviewed record ${recordId} has kind ${prior.metadata.kind}, not ${targetKind}.`);
    }
    if (pending && pending.version !== version) {
      throw new VaultError('An interrupted approval expects a different successor digest; pass the exact prior bytes or repair the chain.');
    }
    ensureDir(root, `${revisionRoot}/${recordId}`, strictPerms);
    targetRelative = `${revisionRoot}/${recordId}/${previousRevision}.md`;
    markerAbs = confinedPath(root, `${revisionRoot}/${recordId}/${previousRevision}.head`, strictPerms);
    expectedMarker = version + '\n';
    // Verify any pre-existing marker digest BEFORE publishing successor.
    if (owned(markerAbs, 'file', strictPerms)) {
      const existingMarker = readFile(markerAbs, 65, strictPerms);
      if (existingMarker !== expectedMarker) {
        throw new VaultError('A different reviewed successor is already expected at this revision marker.');
      }
    }
  }

  // Publish and verify successor bytes BEFORE creating a new revision marker so a race or crash never strands an orphan .head.
  const targetAbs = confinedPath(root, targetRelative, strictPerms);
  const written = publish(runtime, targetAbs, sealed, false);
  const committed = loadRecord(root, targetRelative, strictPerms);
  if (committed.version !== version) {
    throw new VaultError('Reviewed destination path is already occupied by different bytes.');
  }

  if (markerAbs && expectedMarker) {
    publish(runtime, markerAbs, expectedMarker, false);
    if (readFile(markerAbs, 65, strictPerms) !== expectedMarker) {
      throw new VaultError('Concurrent approval wrote a different revision marker.');
    }
  }

  return {
    state: written ? 'approved' : 'already_present',
    receipt: `Recorded as ${recordId}`,
    id: recordId,
    path: prior ? prior.path : targetRelative,
    storage_path: targetRelative,
    version,
    previous_revision: previousRevision ?? null,
    trust_tier: 'owner_cli',
    source_channel: 'cli_manual',
    actor: owner,
    approved_at: now,
  };
}

module.exports = {
  updateRegistrations,
  policyAt,
  bodyOf,
  revisionText,
  approvalCode,
  verifyReview,
  prepareReview,
  sealReview,
  approveLocal,
};
