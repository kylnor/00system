'use strict';

const { createHash } = require('node:crypto');
const { z } = require('zod');

class VaultError extends Error {}

const hash = value => createHash('sha256').update(value).digest('hex');
const MAX_CAPTURE_CHARS = 60_000;

// Harnesses that may register a signed hook or sign an attestation.
const harness = z.enum(['claude-code', 'codex', 't3-antigravity']);
// Harnesses a stored record may name. Wider than the signing set: the session sweep imports
// Gemini logs, and an import is never signed.
const recordHarness = z.enum([...harness.options, 'gemini']);
const signature = z.string().regex(/^[A-Za-z0-9+/]{86}==$/);
const attestation = z.object({
  harness,
  session: z.string().min(1).max(256),
  event: z.string().min(1).max(256),
  origin: z.enum(['typed_owner', 'assistant_final', 'hook', 'injected', 'delegated', 'relayed', 'outside']),
  source: z.string().min(1).max(240)
    .refine(value => value === value.trim() && value.isWellFormed() && !/[\r\n]/.test(value)).optional(),
  signature,
}).strict();

const version = z.string().regex(/^[a-f0-9]{64}$/);
const slug = z.string().regex(/^[a-z0-9][a-z0-9_-]{0,79}$/);
const id = z.string().regex(/^[a-z0-9][a-z0-9._-]{0,119}$/);
const time = z.string().datetime({ offset: true });
const scope = z.enum(['atlas', 'sources']);
const status = z.enum(['active', 'in_flight', 'complete', 'draft', 'superseded', 'retired']);
const kind = z.enum(['note', 'session', 'decision_draft', 'decision', 'preference', 'person', 'project', 'rule']);
const author = z.object({
  id: slug,
  role: z.enum(['user', 'assistant', 'tool', 'import']),
}).strict();
const authority = z.enum(['user_statement', 'assistant_report', 'tool_evidence', 'imported_evidence', 'reviewed']);
const sourceChannel = z.enum(['hook_turn', 'mcp_recall_log', 'cli_manual', 'import']);
const trustTier = z.enum(['unattested_local', 'owner_cli', 'ed25519_attested']);

const reference = z.string().trim().min(1).max(240).refine(value => !/[\r\n]/.test(value));
const title = z.string().trim().min(1).max(200).refine(value => !/[\r\n]/.test(value));

const approval = z.object({
  actor: slug,
  revision: version,
  approved_at: time.optional(),
  evidence: id.optional(),
  evidence_version: version.optional(),
}).strict().refine(
  value => Boolean(value.evidence) === Boolean(value.evidence_version),
  'approval evidence and evidence_version must be supplied together',
);

const record = z.object({
  schema: z.literal(1),
  id,
  kind,
  status,
  scope,
  author,
  authority,
  source_channel: sourceChannel.optional(),
  trust_tier: trustTier.optional(),
  harness: recordHarness.optional(),
  session_id: z.string().min(1).max(256).optional(),
  recorded_at: time,
  event_at: time.nullable(),
  title,
  sources: z.array(reference).max(16),
  project: slug.optional(),
  aliases: z.array(title).max(12).optional(),
  captured_by: slug.optional(),
  event_digest: version.optional(),
  corrects: id.optional(),
  superseded_by: id.optional(),
  approval: approval.optional(),
  approved_revision: version.optional(),
  previous_revision: version.optional(),
  attestation: attestation.nullable().optional(),
  rationale: reference.optional(),
  revisit_if: reference.optional(),
}).strict().superRefine((value, ctx) => {
  const attested = value.trust_tier === 'ed25519_attested';
  const strictUserStatement = value.authority === 'user_statement' && (attested || value.source_channel === undefined);
  if ((value.scope === 'atlas' && value.authority !== 'reviewed') ||
      ((value.authority === 'reviewed') !== Boolean(value.approval)) ||
      (value.authority === 'reviewed' && value.scope !== 'atlas') ||
      (value.approved_revision && (value.scope !== 'sources' || value.authority !== 'imported_evidence')) ||
      (value.authority === 'user_statement' && value.author.role !== 'user') ||
      (strictUserStatement && !value.attestation) ||
      (attested && value.scope === 'sources' && !value.attestation) ||
      (value.attestation && (!value.captured_by || !value.event_at)) ||
      (value.previous_revision && value.authority !== 'reviewed') ||
      (value.kind === 'decision' && (!value.approval || !value.rationale)) ||
      (value.status === 'superseded' && !value.superseded_by) ||
      (Boolean(value.captured_by) !== Boolean(value.event_digest) && value.source_channel !== 'hook_turn')) {
    ctx.addIssue({ code: 'custom', message: 'incomplete provenance or review metadata' });
  }
});

// Strict MCP recall_log input schema: NEVER exposes source_channel, trust_tier, attestation, author, or authority.
const capture = z.object({
  key: z.string().min(1).max(128).regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/)
    .describe('Stable idempotent key for this capture (1-128 chars; must start with a letter or digit, then letters, digits, ., _, :, -). Within the same UTC month (of event_at if provided, else the write time), identical retries deduplicate while changed content conflicts and preserves the existing record; do not reuse a key across different months.'),
  kind: z.enum(['note', 'session', 'decision_draft'])
    .describe('Record category: note for observations, session for handoffs/summaries, decision_draft for proposals awaiting owner approval.'),
  title: title.describe('Single-line title (1-200 chars, no newlines).'),
  body: z.string().min(1).max(MAX_CAPTURE_CHARS)
    .refine(value => value.trim().length > 0 && value.isWellFormed() && !value.includes('\0'))
    .describe('Markdown body (non-empty UTF-8, max 60,000 chars).'),
  event_at: time.optional()
    .describe('Optional ISO 8601 timestamp with timezone offset (e.g. 2026-12-02T09:00:00Z).'),
  sources: z.array(reference).max(16).default([])
    .describe('Up to 16 single-line source references (file paths, URLs, or thread links).'),
  project: slug.optional()
    .describe('Optional lowercase project slug (a-z, 0-9, _, -).'),
  aliases: z.array(title).max(12).optional()
    .describe('Up to 12 alternate single-line names or search aliases.'),
  corrects: id.optional()
    .describe('Optional ID of the record this entry corrects (format-checked only; the target is not verified to exist).'),
}).strict();

const callerEntry = z.object({
  name: slug,
  synth: slug,
  worker: z.boolean().default(false),
  soul: version.optional(),
  voice: version.optional(),
  scopes: z.array(scope).max(2),
  revoked: z.boolean().default(false),
  hook: z.object({
    harness,
    public_key: z.string().regex(/^[A-Za-z0-9+/]{58}[A-Za-z0-9+/=]{2}$/).optional(),
  }).strict().optional(),
  writer: z.object({
    state: z.enum(['active', 'paused']),
    channel: z.enum(['model', 'hook']).default('model'),
    author,
    authority: authority.exclude(['reviewed']),
  }).strict().refine(value => ({
    user: 'user_statement',
    assistant: 'assistant_report',
    tool: 'tool_evidence',
    import: 'imported_evidence',
  })[value.author.role] === value.authority && (value.author.role !== 'user' || value.channel === 'hook')).optional(),
}).strict();

const registrations = z.object({
  schema: z.literal(1),
  shared: version.optional(),
  owner: slug.optional(),
  callers: z.array(callerEntry).max(128)
    .refine(callers => new Set(callers.map(caller => caller.name)).size === callers.length,
      'duplicate caller names in registrations'),
}).strict();

const vaultMeta = z.object({
  schema: z.literal(1),
  mode: z.enum(['local', 'strict']).default('local'),
}).strict();

function checked(schema, value, message) {
  const result = schema.safeParse(value);
  if (!result.success) throw new VaultError(message);
  return result.data;
}

// Each frontmatter value is a JSON literal on a single line, a restricted YAML subset.
function encode(metadata, body) {
  const lines = Object.entries(metadata)
    .filter(([, value]) => value !== undefined)
    .map(([key, value]) => `${key}: ${JSON.stringify(value)}`);
  const cleanBody = body.endsWith('\n') ? body.slice(0, -1) : body;
  return `---\n${lines.join('\n')}\n---\n\n${cleanBody}\n`;
}

function decode(raw) {
  const normalized = raw.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  const end = lines.indexOf('---', 1);
  if (lines[0] !== '---' || end < 2 || end > 40) throw new VaultError('Invalid record frontmatter.');
  const metadata = Object.create(null);
  try {
    for (const line of lines.slice(1, end)) {
      const field = /^([a-z_]+): (.+)$/.exec(line);
      if (!field || Object.hasOwn(metadata, field[1])) throw new Error();
      metadata[field[1]] = JSON.parse(field[2]);
    }
  } catch {
    throw new VaultError('Invalid record frontmatter.');
  }
  if (!normalized.endsWith('\n') || lines[end + 1] !== '' || !lines.slice(end + 2, -1).join('\n').trim()) {
    throw new VaultError('Invalid record body.');
  }
  return { metadata: checked(record, metadata, 'Invalid record metadata.'), lines, bodyAt: end + 1 };
}

// Reject recognizable credential forms before serializing. Intake errors never echo matches.
const credential = /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[\w]{36,}|sk-(?:ant-|proj-)?[\w-]{20,}|xox[bpors]-[\w-]{10,}|AIza[\w-]{35}|[sr]k_live_[\w-]{20,}|l[r][rw]_[\w-]{20,})\b|\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]+@|\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}|\b(?:api[_ -]?key|access[_ -]?token|password)\s*[:=]\s*["']?(?:bearer\s+)?\S{8,}|\bauthorization\s*[:=]\s*["']?(?:bearer|basic)\s+\S{8,}/i;

module.exports = {
  MAX_CAPTURE_CHARS,
  harness,
  attestation,
  signature,
  VaultError,
  hash,
  version,
  slug,
  id,
  time,
  scope,
  status,
  kind,
  author,
  authority,
  sourceChannel,
  trustTier,
  reference,
  title,
  capture,
  record,
  approval,
  callerEntry,
  registrations,
  vaultMeta,
  checked,
  encode,
  decode,
  credential,
};
