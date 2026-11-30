'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { VaultError, slug, hash, checked } = require('../vault/schema');
const {
  UnsafePathError,
  openRoot,
  ensureDir,
  confinedPath,
  owned,
  ownedRuntimeFile,
  readFile,
  publish,
} = require('../vault/files');
const { policyAt } = require('../vault/review');
const { ROUNDS_BASELINE } = require('./notice');

const TEMPLATES_DIR = path.resolve(__dirname, '..', '..', 'templates');
const VOICES_DIR = path.join(TEMPLATES_DIR, 'voices');
const CATALOG_PATH = path.join(VOICES_DIR, 'catalog.json');
const DEFAULT_VOICE_TEMPLATE = path.join(TEMPLATES_DIR, 'voice.md');
const VOICE_ID_RE = /^[a-z0-9][a-z0-9-]{0,39}$/;
const VOICE_FILE_RE = /^[a-z0-9][a-z0-9-]{0,39}\.md$/;
const MAX_VOICE_BYTES = 16_384;

function readUtf8Strict(filePath, maxBytes = MAX_VOICE_BYTES) {
  const stat = fs.lstatSync(filePath);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new UnsafePathError('Voice template must be a regular non-symlink file.');
  }
  if (stat.size > maxBytes) {
    throw new VaultError('Voice template exceeds maximum size limit.');
  }
  const bytes = fs.readFileSync(filePath);
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new VaultError('Voice template is not valid UTF-8.');
  }
}

function loadVoiceCatalog() {
  const realDir = fs.realpathSync(VOICES_DIR);
  const realCatalog = fs.realpathSync(CATALOG_PATH);
  if (!realCatalog.startsWith(realDir + path.sep)) {
    throw new UnsafePathError('Voice catalog escapes templates/voices.');
  }
  const raw = readUtf8Strict(CATALOG_PATH, 256 * 1024);
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new VaultError('Voice catalog JSON is invalid.');
  }
  if (!parsed || parsed.schema !== 1 || !Array.isArray(parsed.groups) || !Array.isArray(parsed.voices)) {
    throw new VaultError('Voice catalog schema is invalid.');
  }
  const groupIds = new Set();
  for (const group of parsed.groups) {
    if (!group || typeof group.id !== 'string' || !VOICE_ID_RE.test(group.id) || typeof group.label !== 'string') {
      throw new VaultError('Voice catalog group entry is invalid.');
    }
    groupIds.add(group.id);
  }
  const seenIds = new Set();
  for (const voice of parsed.voices) {
    if (
      !voice ||
      typeof voice.id !== 'string' ||
      !VOICE_ID_RE.test(voice.id) ||
      seenIds.has(voice.id) ||
      typeof voice.name !== 'string' ||
      typeof voice.group !== 'string' ||
      !groupIds.has(voice.group) ||
      typeof voice.file !== 'string' ||
      !VOICE_FILE_RE.test(voice.file)
    ) {
      throw new VaultError('Voice catalog entry is invalid.');
    }
    seenIds.add(voice.id);
  }
  return parsed;
}

function listVoices({ group } = {}) {
  const catalog = loadVoiceCatalog();
  let voices = catalog.voices;
  let groups = catalog.groups;
  if (group !== undefined && group !== null && String(group).trim() !== '') {
    const cleanGroup = String(group).trim().toLowerCase();
    const matchedGroup = catalog.groups.find(g => g.id === cleanGroup);
    if (!matchedGroup) {
      const valid = catalog.groups.map(g => g.id).join(', ');
      throw new VaultError(`Unknown voice group '${group}'. Choose one of: ${valid}.`);
    }
    groups = [matchedGroup];
    voices = catalog.voices.filter(v => v.group === cleanGroup);
  }
  return {
    schema: 1,
    note: catalog.note,
    count: voices.length,
    groups,
    voices: voices.map(({ file: _file, ...meta }) => meta),
  };
}

function resolveVoicePreset(voiceId) {
  const normalized = String(voiceId || '').trim().toLowerCase();
  if (!VOICE_ID_RE.test(normalized)) {
    throw new VaultError(`Invalid voice preset '${voiceId}'. Run \`00system voices list\` to see available presets.`);
  }
  const catalog = loadVoiceCatalog();
  const entry = catalog.voices.find(v => v.id === normalized);
  if (!entry) {
    throw new VaultError(`Unknown voice preset '${normalized}'. Run \`00system voices list\` to see available presets.`);
  }
  const realDir = fs.realpathSync(VOICES_DIR);
  const candidate = path.join(VOICES_DIR, entry.file);
  const lstat = fs.lstatSync(candidate, { throwIfNoEntry: false });
  if (!lstat || lstat.isSymbolicLink() || !lstat.isFile()) {
    throw new UnsafePathError(`Voice preset file is missing or unsafe: ${entry.file}`);
  }
  const realFile = fs.realpathSync(candidate);
  if (!realFile.startsWith(realDir + path.sep)) {
    throw new UnsafePathError('Voice preset path escapes templates/voices.');
  }
  const content = readUtf8Strict(candidate, MAX_VOICE_BYTES);
  const bytes = Buffer.byteLength(content, 'utf8');
  return {
    id: entry.id,
    name: entry.name,
    group: entry.group,
    archetype: entry.archetype,
    tagline: entry.tagline,
    best_for: entry.best_for,
    tone_tags: entry.tone_tags,
    bytes,
    content,
  };
}

function showVoice(voiceId) {
  const preset = resolveVoicePreset(voiceId);
  const { content, ...voice } = preset;
  return {
    state: 'ok',
    voice,
    content,
  };
}

function resolveDefaultSynth(policy) {
  const primary = policy.callers.find(
    caller => !caller.revoked && !caller.worker && !caller.hook && caller.synth !== 'zero',
  );
  if (primary?.synth) return primary.synth;
  throw new VaultError('No primary non-zero synth found in crew/registrations.json. Pass `--synth <name>` explicitly.');
}

function defaultStarterVoiceContent() {
  if (fs.existsSync(DEFAULT_VOICE_TEMPLATE)) {
    return fs.readFileSync(DEFAULT_VOICE_TEMPLATE, 'utf8').trim();
  }
  return '';
}

function prepareVoiceApply(rootInput, voiceId, { synth, force = false, allowUnregistered = false } = {}) {
  const preset = resolveVoicePreset(voiceId);
  const { root, meta: vaultMeta, strictPerms } = openRoot(rootInput);
  const runtime = path.join(root, '.00system');
  const policy = policyAt(root, strictPerms);

  const explicitSynth = synth !== undefined && synth !== null && String(synth).trim() !== '';
  const targetSynth = explicitSynth
    ? checked(slug, String(synth).trim(), 'Invalid synth name.')
    : resolveDefaultSynth(policy);

  if (targetSynth === 'zero' && !(explicitSynth && force)) {
    throw new VaultError(
      "Refusing to overwrite Zero's household voice (`crew/zero/voice.md`). Pass both `--synth zero --force` if you really intend to replace Zero's voice.",
    );
  }

  if (policy.callers.some(caller => (caller.name === targetSynth || caller.synth === targetSynth) && caller.revoked)) {
    throw new VaultError(`Synth '${targetSynth}' is revoked in crew/registrations.json.`);
  }
  const registeredCallers = policy.callers.filter(
    caller => caller.synth === targetSynth && !caller.revoked && !caller.worker,
  );
  if (!registeredCallers.length && !allowUnregistered) {
    throw new VaultError(
      `Synth '${targetSynth}' is not registered as an active non-worker caller in crew/registrations.json.`,
    );
  }

  const relative = `crew/${targetSynth}/voice.md`;
  let targetAbs = null;
  let existed = false;
  if (owned(path.join(root, 'crew', targetSynth), 'dir', strictPerms)) {
    targetAbs = confinedPath(root, relative, strictPerms);
    existed = Boolean(owned(targetAbs, 'file', strictPerms));
  }

  if (existed && !force) {
    const existingText = readFile(targetAbs, MAX_VOICE_BYTES, strictPerms).trim();
    const starter = defaultStarterVoiceContent();
    const fallbackInitStarter = `# ${targetSynth} Voice\n\nPlain words, short sentences, concrete evidence.`;
    const fallbackConnectStarter = `# ${targetSynth} voice\n\nClear, direct, honest.`;
    if (existingText && existingText !== starter && existingText !== fallbackInitStarter && existingText !== fallbackConnectStarter) {
      throw new VaultError(
        `${relative} already contains custom or preset content. Pass \`--force\` to replace it, or edit ${relative} directly.`,
      );
    }
  }

  return {
    preset,
    root,
    runtime,
    vaultMeta,
    strictPerms,
    policy,
    targetSynth,
    registeredCallers,
    relative,
    existed,
  };
}

function assertCanApplyVoice(rootInput, voiceId, options = {}) {
  const plan = prepareVoiceApply(rootInput, voiceId, options);
  return {
    voice: plan.preset.id,
    name: plan.preset.name,
    synth: plan.targetSynth,
    path: plan.relative,
    would_overwrite: plan.existed,
  };
}

function applyVoice(rootInput, voiceId, { synth, force = false } = {}) {
  const {
    preset,
    root,
    runtime,
    vaultMeta,
    strictPerms,
    policy,
    targetSynth,
    registeredCallers,
    relative,
    existed,
  } = prepareVoiceApply(rootInput, voiceId, { synth, force });

  ensureDir(root, `crew/${targetSynth}`, strictPerms);
  const targetAbs = confinedPath(root, relative, strictPerms);
  publish(runtime, targetAbs, preset.content, true);

  const newHash = hash(preset.content);
  const hasPins = Boolean(policy.shared) || policy.callers.some(c => Boolean(c.soul || c.voice));
  const pinStale = registeredCallers.some(c => c.voice !== newHash);
  const pinRequired = Boolean((hasPins || vaultMeta.mode === 'strict') && pinStale);
  const hasBaseline = Boolean(ownedRuntimeFile(root, ROUNDS_BASELINE, strictPerms));

  const nextSteps = [];
  if (pinRequired) nextSteps.push('00system memory pin');
  if (hasBaseline) nextSteps.push('00system zero rounds --accept-baseline');

  return {
    state: 'applied',
    root,
    synth: targetSynth,
    voice: preset.id,
    name: preset.name,
    path: relative,
    bytes: preset.bytes,
    overwrote: existed,
    pin_required: pinRequired,
    next_steps: nextSteps,
  };
}

function formatVoiceCatalogText(listing) {
  const idWidth = Math.max(14, ...listing.voices.map(v => v.id.length)) + 2;
  const lines = [
    `Optional Voice Catalog (${listing.count} presets)`,
    'All presets are optional: keep the default voice.md, pick one below, or write your own.',
    '',
  ];
  for (const group of listing.groups) {
    const items = listing.voices.filter(v => v.group === group.id);
    if (!items.length) continue;
    lines.push(`${group.label} [${group.id}]`);
    for (const item of items) {
      lines.push(`  ${item.id.padEnd(idWidth)}${item.name} - ${item.tagline}`);
    }
    lines.push('');
  }
  lines.push('Inspect a voice:  00system voices show <id> --text');
  lines.push('Apply a voice:    00system voices apply <id> [--synth <name>] [--force]');
  return lines.join('\n') + '\n';
}

module.exports = {
  VOICES_DIR,
  VOICE_ID_RE,
  loadVoiceCatalog,
  listVoices,
  resolveVoicePreset,
  showVoice,
  assertCanApplyVoice,
  applyVoice,
  formatVoiceCatalogText,
};
