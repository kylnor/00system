'use strict';

// Every fixture in this file is synthetic. No real session log content appears here.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { initialize } = require('../lib/vault/files');
const { createVault, checkVault } = require('../lib/vault/store');
const { acceptLocalCapture, acceptSignedHook } = require('../lib/vault/capture');
const { sweepSessions, readJsonLines, ADAPTER_NAMES } = require('../lib/vault/sweep');
const { decode, hash, VaultError } = require('../lib/vault/schema');

const INDEX_JS = path.resolve(__dirname, '..', 'index.js');

function setup() {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), '00system-sweep-'));
  fs.chmodSync(base, 0o700);
  const vaultRoot = path.join(base, 'memory');
  initialize(vaultRoot, { synth: 'builder', owner: 'owner', saveConfig: false });
  const source = path.join(base, 'logs');
  fs.mkdirSync(source, { recursive: true });
  return { base, vaultRoot, source, done: () => fs.rmSync(base, { recursive: true, force: true }) };
}

function writeLines(file, objects, tail = '') {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, objects.map(o => JSON.stringify(o) + '\n').join('') + tail);
}

function appendLines(file, objects) {
  fs.appendFileSync(file, objects.map(o => JSON.stringify(o) + '\n').join(''));
}

function eventFiles(vaultRoot) {
  const out = [];
  const walk = rel => {
    for (const entry of fs.readdirSync(path.join(vaultRoot, rel), { withFileTypes: true })) {
      const child = `${rel}/${entry.name}`;
      if (entry.isDirectory()) walk(child);
      else if (entry.name.endsWith('.md')) out.push(child);
    }
  };
  walk('sources/events');
  return out.sort();
}

function records(vaultRoot) {
  return eventFiles(vaultRoot).map(rel => {
    const raw = fs.readFileSync(path.join(vaultRoot, rel), 'utf8');
    return { rel, raw, metadata: decode(raw).metadata };
  });
}

// quietMs 0: a fixture written a moment ago counts as finished.
function sweep(vaultRoot, options) {
  return sweepSessions(vaultRoot, { quietMs: 0, env: {}, ...options });
}

// ---------------------------------------------------------------- Gemini fixtures

function geminiHeader(sessionId, kind = 'main') {
  return { sessionId, projectHash: 'fixture', startTime: '2026-03-04T10:00:00.000Z', lastUpdated: '2026-03-04T10:00:00.000Z', kind };
}

function geminiTurn(n, at, prompt, reply) {
  return [
    { id: `u${n}`, timestamp: at, type: 'user', content: [{ text: prompt }] },
    {
      id: `g${n}a`, timestamp: at, type: 'gemini', content: '',
      thoughts: [{ subject: 'FIXTURE-THOUGHT', description: 'FIXTURE-THOUGHT-BODY' }],
      toolCalls: [{ name: 'run_shell', args: { command: 'FIXTURE-TOOL-ARGS' }, result: 'FIXTURE-TOOL-RESULT' }],
    },
    { id: `t${n}`, timestamp: at, type: 'user', content: [{ functionResponse: { name: 'run_shell', response: { output: 'FIXTURE-TOOL-RESULT' } } }] },
    { id: `g${n}b`, timestamp: at, type: 'gemini', content: reply, thoughts: [{ subject: 'FIXTURE-THOUGHT', description: 'FIXTURE-THOUGHT-BODY' }] },
  ];
}

function geminiFile(source, name = 'session-fixture-one.jsonl', project = 'project-a') {
  return path.join(source, project, 'chats', name);
}

// ---------------------------------------------------------------- Codex fixtures

function codexMeta(id, extra = {}) {
  return { timestamp: '2026-05-06T08:00:00.000Z', type: 'session_meta', payload: { id, thread_source: 'user', source: 'exec', ...extra } };
}

function codexTurn(turnId, at, prompt, reply) {
  const pass = kinds => ({ content_item_kinds: kinds, turn_id: turnId });
  return [
    { timestamp: at, type: 'event_msg', payload: { type: 'task_started', turn_id: turnId } },
    {
      timestamp: at, type: 'response_item',
      payload: {
        type: 'message', role: 'user',
        content: [
          { type: 'input_text', text: 'FIXTURE-AGENTS-INSTRUCTIONS' },
          { type: 'input_text', text: '<environment_context>FIXTURE-ENVIRONMENT</environment_context>' },
        ],
        internal_chat_message_metadata_passthrough: pass(['agents_md.instructions', 'environments.environment_context']),
      },
    },
    {
      timestamp: at, type: 'response_item',
      payload: {
        type: 'message', role: 'user', content: [{ type: 'input_text', text: prompt }],
        internal_chat_message_metadata_passthrough: pass(['user.text']),
      },
    },
    {
      timestamp: at, type: 'response_item',
      payload: {
        type: 'message', role: 'assistant', phase: 'commentary',
        content: [{ type: 'output_text', text: 'FIXTURE-COMMENTARY' }],
        internal_chat_message_metadata_passthrough: pass(null),
      },
    },
    { timestamp: at, type: 'response_item', payload: { type: 'reasoning', summary: [{ type: 'summary_text', text: 'FIXTURE-THOUGHT' }] } },
    { timestamp: at, type: 'response_item', payload: { type: 'function_call', name: 'shell', arguments: 'FIXTURE-TOOL-ARGS' } },
    { timestamp: at, type: 'response_item', payload: { type: 'function_call_output', output: 'FIXTURE-TOOL-RESULT' } },
    {
      timestamp: at, type: 'response_item',
      payload: {
        type: 'message', role: 'assistant', phase: 'final_answer',
        content: [{ type: 'output_text', text: reply }],
        internal_chat_message_metadata_passthrough: pass(null),
      },
    },
    { timestamp: at, type: 'event_msg', payload: { type: 'task_complete', turn_id: turnId, last_agent_message: reply } },
  ];
}

function codexFile(source, name = 'rollout-fixture-one.jsonl') {
  return path.join(source, '2026', '05', '06', name);
}

// ---------------------------------------------------------------- Antigravity fixtures

function antigravityFile(source, conversation) {
  return path.join(source, '0'.repeat(64), 'antigravity-acp', 'brain', conversation, '.system_generated', 'logs', 'transcript_full.jsonl');
}

function agInput(step, at, prompt) {
  return {
    step_index: step, source: 'USER_EXPLICIT', type: 'USER_INPUT', status: 'DONE', created_at: at,
    content: `<USER_REQUEST>\n${prompt}\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nFIXTURE-METADATA\n</ADDITIONAL_METADATA>`,
  };
}

function agWork(step, at) {
  return [
    {
      step_index: step, source: 'MODEL', type: 'PLANNER_RESPONSE', status: 'DONE', created_at: at,
      content: 'FIXTURE-INTERIM-NARRATION', thinking: 'FIXTURE-THOUGHT', tool_calls: [{ name: 'run_command', args: { CommandLine: 'FIXTURE-TOOL-ARGS' } }],
    },
    { step_index: step + 1, source: 'MODEL', type: 'RUN_COMMAND', status: 'DONE', created_at: at, content: 'FIXTURE-TOOL-RESULT' },
    // A stale RUNNING status in the middle of a finished turn must not hold the turn back.
    { step_index: step + 2, source: 'MODEL', type: 'GENERIC', status: 'RUNNING', created_at: at, content: 'FIXTURE-TOOL-RESULT' },
    { step_index: step + 3, source: 'SYSTEM', type: 'SYSTEM_MESSAGE', status: 'DONE', created_at: at, content: 'FIXTURE-SYSTEM-BODY' },
  ];
}

function agReply(step, at, reply) {
  return [
    { step_index: step, source: 'MODEL', type: 'PLANNER_RESPONSE', status: 'DONE', created_at: at, content: reply, thinking: 'FIXTURE-THOUGHT' },
    { step_index: step + 1, source: 'SYSTEM', type: 'CHECKPOINT', status: 'DONE', created_at: at, content: 'FIXTURE-CHECKPOINT-BODY' },
  ];
}

// A Codex turn in its smallest form: the typed prompt as an event, then the completion event.
function codexPlain(turnId, at, prompt, reply) {
  return [
    { timestamp: at, type: 'event_msg', payload: { type: 'task_started', turn_id: turnId } },
    { timestamp: at, type: 'event_msg', payload: { type: 'user_message', message: prompt } },
    { timestamp: at, type: 'event_msg', payload: { type: 'task_complete', turn_id: turnId, last_agent_message: reply } },
  ];
}

function hookFor(vaultRoot, harness = 'codex') {
  return payload => acceptLocalCapture(vaultRoot, { harness, caller: 'builder', payload, env: {} });
}

// Both hook phases of one turn. Returns the two results.
function hookTurn(vaultRoot, session, turnId, at, prompt, reply) {
  const hook = hookFor(vaultRoot);
  const id = turnId ? { turn_id: turnId } : {};
  return [
    hook({ hook_event_name: 'UserPromptSubmit', session_id: session, ...id, prompt, event_at: at }),
    hook({ hook_event_name: 'Stop', session_id: session, ...id, last_assistant_message: reply }),
  ];
}

const AT = '2026-05-06T08:00:00.000Z';
const ASK = 'Describe the greengage retry policy.';
const ANSWER = 'The final decision is to retry the greengage job twice.';
const NARRATION = 'I am checking the greengage retry policy now.';

const NEVER_WRITTEN = /FIXTURE-(THOUGHT|TOOL-ARGS|TOOL-RESULT|COMMENTARY|AGENTS-INSTRUCTIONS|ENVIRONMENT|METADATA|SYSTEM-BODY|CHECKPOINT-BODY|INTERIM-NARRATION)/;

// ================================================================ Gemini

test('sweep imports Gemini turns with original timestamps, hook-shaped records and month placement', () => {
  const t = setup();
  try {
    writeLines(geminiFile(t.source), [
      geminiHeader('gem-session-one'),
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'How do I rotate the marmalade index safely?', 'Rotate it with the quince lever, then rebuild.'),
      { id: 'info1', timestamp: '2026-03-04T10:01:00.000Z', type: 'info', content: 'FIXTURE-SYSTEM-BODY' },
      ...geminiTurn(2, '2026-04-09T15:30:00.000Z', 'What changed in the apricot scheduler last week?', 'The apricot scheduler now batches by orchard.'),
    ]);

    const result = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(result.state, 'ok');
    assert.equal(result.harness, 'gemini');
    assert.equal(result.record_harness, 'gemini');
    assert.deepEqual(result.sessions, { seen: 1, swept: 1, unchanged: 0, subagent: 0, changed: 0, failed: 0 });
    assert.equal(result.turns.imported, 2);
    assert.equal(result.turns.skipped, 0);

    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    assert.match(recs[0].rel, /^sources\/events\/2026\/03\/gemini-[a-f0-9]{12}-0001\.md$/);
    assert.match(recs[1].rel, /^sources\/events\/2026\/04\/gemini-[a-f0-9]{12}-0002\.md$/);

    const first = recs[0].metadata;
    assert.equal(first.kind, 'session');
    assert.equal(first.status, 'complete');
    assert.equal(first.scope, 'sources');
    assert.equal(first.source_channel, 'import');
    assert.equal(first.harness, 'gemini');
    assert.equal(first.session_id, 'gem-session-one');
    assert.equal(first.event_at, '2026-03-04T10:00:00.000Z');
    assert.equal(first.author.id, 'builder');
    assert.equal(first.captured_by, undefined);
    assert.ok(first.sources.includes('sweep:gemini'));
    assert.ok(first.sources.some(s => /^capture:gemini\/[a-f0-9]{12}$/.test(s)));
    assert.ok(first.sources.some(s => /^turn:[a-f0-9]{16}$/.test(s)));
    assert.equal(recs[1].metadata.event_at, '2026-04-09T15:30:00.000Z');

    assert.match(recs[0].raw, /## User\n\nHow do I rotate the marmalade index safely\?\n\n## Assistant \(builder\)\n\nRotate it with the quince lever, then rebuild\./);
    for (const rec of recs) assert.doesNotMatch(rec.raw, NEVER_WRITTEN);
  } finally {
    t.done();
  }
});

test('sweep is idempotent, survives a lost cursor, and imports only new turns when a session grows', () => {
  const t = setup();
  try {
    const file = geminiFile(t.source);
    writeLines(file, [
      geminiHeader('gem-session-grow'),
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Explain the walnut retry budget please.', 'Three attempts with a doubling delay.'),
    ]);
    assert.equal(sweep(t.vaultRoot, { harness: 'gemini', source: t.source }).turns.imported, 1);
    const before = eventFiles(t.vaultRoot);
    const beforeRaw = fs.readFileSync(path.join(t.vaultRoot, before[0]), 'utf8');

    const again = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(again.turns.imported, 0);
    assert.equal(again.sessions.unchanged, 1);
    assert.deepEqual(eventFiles(t.vaultRoot), before);
    assert.equal(fs.readFileSync(path.join(t.vaultRoot, before[0]), 'utf8'), beforeRaw);

    // The cursor is an optimization only: without it the records on disk still prevent a rewrite.
    fs.rmSync(path.join(t.vaultRoot, '.00system', 'sweep-state'), { recursive: true, force: true });
    const cold = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(cold.turns.imported, 0);
    assert.equal(cold.skipped.already_imported, 1);
    assert.deepEqual(eventFiles(t.vaultRoot), before);

    appendLines(file, geminiTurn(2, '2026-03-05T09:00:00.000Z', 'And what is the hazelnut timeout now?', 'Forty seconds, set in the grove config.'));
    const grown = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(grown.turns.imported, 1);
    assert.equal(grown.skipped.already_imported, 1);
    const after = eventFiles(t.vaultRoot);
    assert.equal(after.length, 2);
    assert.match(after[1], /-0002\.md$/);
    assert.equal(fs.readFileSync(path.join(t.vaultRoot, before[0]), 'utf8'), beforeRaw);
  } finally {
    t.done();
  }
});

test('sweep screens Gemini preambles, subagent sessions, credentials, trivial pairs and --since', () => {
  const t = setup();
  try {
    writeLines(geminiFile(t.source), [
      geminiHeader('gem-session-screens'),
      { id: 'p1', timestamp: '2026-03-04T09:59:00.000Z', type: 'user', content: [{ text: '<session_context>\nFIXTURE-ENVIRONMENT\n</session_context>' }] },
      { id: 'p1r', timestamp: '2026-03-04T09:59:01.000Z', type: 'gemini', content: 'Understood, context loaded for this session.' },
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Store this: password = fixture-not-a-real-secret', 'Stored the value you gave me in the note.'),
      ...geminiTurn(2, '2026-03-04T10:05:00.000Z', 'ok thanks', 'You are welcome!'),
      ...geminiTurn(3, '2026-01-02T10:00:00.000Z', 'Which pear branch holds the old exporter?', 'The orchard-legacy branch holds it.'),
      ...geminiTurn(4, '2026-03-04T10:10:00.000Z', '<hook_context>FIXTURE-ENVIRONMENT</hook_context>\nSummarize the fig pipeline stages.', 'Ingest, dry, press and ship.'),
    ]);
    // A sub-agent run stored beside its parent session.
    writeLines(path.join(t.source, 'project-a', 'chats', 'gem-session-screens', 'child-one.jsonl'), [
      geminiHeader('gem-child-one', 'subagent'),
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Delegated: count the lemon fixtures.', 'There are nine lemon fixtures.'),
    ]);
    // A sub-agent session identified only by its header.
    writeLines(geminiFile(t.source, 'session-fixture-sub.jsonl', 'project-b'), [
      geminiHeader('gem-child-two', 'subagent'),
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Delegated: list the lime fixtures.', 'There are four lime fixtures.'),
    ]);

    const result = sweep(t.vaultRoot, { harness: 'gemini', source: t.source, since: '2026-02-01' });
    assert.equal(result.sessions.seen, 3);
    assert.equal(result.sessions.subagent, 2);
    assert.equal(result.sessions.swept, 1);
    assert.equal(result.turns.imported, 1);
    assert.deepEqual(result.skipped, { injected_preamble: 1, possible_credential: 1, trivial: 1, before_since: 1 });

    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.match(recs[0].raw, /## User\n\nSummarize the fig pipeline stages\./);
    assert.doesNotMatch(recs[0].raw, /hook_context|fixture-not-a-real-secret|lemon|lime/);

    // Widening --since re-reads the settled log and picks up the older turn.
    const widened = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(widened.turns.imported, 1);
    assert.equal(records(t.vaultRoot).length, 2);

    // The worker environment switch that silences capture silences the sweep too.
    const worker = sweepSessions(t.vaultRoot, { harness: 'gemini', source: t.source, quietMs: 0, env: { ZEROSYSTEM_WORKER: '1' } });
    assert.equal(worker.state, 'skipped');
    assert.equal(worker.reason, 'worker_or_subagent');
  } finally {
    t.done();
  }
});

test('sweep tolerates malformed and half-written lines and picks the turn up on a later run', () => {
  const t = setup();
  try {
    const file = geminiFile(t.source);
    const second = geminiTurn(2, '2026-03-04T11:00:00.000Z', 'How large is the cherry buffer today?', 'Sixty-four entries, flushed hourly.');
    const lastLine = JSON.stringify(second[3]);
    writeLines(file, [
      geminiHeader('gem-session-torn'),
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Where does the peach loader read its manifest?', 'From the crate directory at startup.'),
    ]);
    fs.appendFileSync(file, '{"id": "broken", "type": \n');
    appendLines(file, second.slice(0, 3));
    fs.appendFileSync(file, lastLine.slice(0, 25));
    const sourceBefore = fs.readFileSync(file);

    const torn = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(torn.state, 'ok');
    assert.equal(torn.turns.imported, 1);
    assert.equal(torn.skipped.incomplete, 1);
    assert.equal(torn.lines.malformed, 1);
    assert.equal(torn.lines.partial_tail, 1);
    assert.deepEqual(fs.readFileSync(file), sourceBefore, 'source log must never be modified');

    fs.appendFileSync(file, lastLine.slice(25) + '\n');
    const healed = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(healed.turns.imported, 1);
    assert.equal(healed.lines.partial_tail, 0);
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    assert.match(recs[1].raw, /Sixty-four entries, flushed hourly\./);
  } finally {
    t.done();
  }
});

test('sweep leaves a turn that is still running, and honors Gemini rewinds and rewrites', () => {
  const t = setup();
  try {
    const file = geminiFile(t.source);
    writeLines(file, [
      geminiHeader('gem-session-live'),
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Draft the mango rollout checklist.', 'FIXTURE-OLD-REPLY that gets rewritten.'),
      // The same message id written again replaces the earlier copy.
      { id: 'g1b', timestamp: '2026-03-04T10:00:30.000Z', type: 'gemini', content: 'Checklist: freeze, bake, verify, release.' },
      ...geminiTurn(2, '2026-03-04T10:10:00.000Z', 'This prompt is rewound away entirely.', 'And so is this reply to it.'),
      { $rewindTo: 'u2' },
      ...geminiTurn(3, '2026-03-04T10:20:00.000Z', 'Now estimate the papaya backlog size.', 'About two hundred items remain.').slice(0, 2),
    ]);

    // Default quiet window: the file was written just now, so the last turn is left alone.
    const live = sweepSessions(t.vaultRoot, { harness: 'gemini', source: t.source, env: {} });
    assert.equal(live.turns.imported, 1);
    assert.equal(live.skipped.incomplete, 1);
    let recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.match(recs[0].raw, /Checklist: freeze, bake, verify, release\./);
    assert.doesNotMatch(recs[0].raw, /FIXTURE-OLD-REPLY/);

    appendLines(file, geminiTurn(3, '2026-03-04T10:20:00.000Z', 'Now estimate the papaya backlog size.', 'About two hundred items remain.').slice(2));
    const finished = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(finished.turns.imported, 1);
    recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    assert.ok(recs.every(rec => !/rewound away/.test(rec.raw)));
  } finally {
    t.done();
  }
});

test('sweep --dry-run counts turns and writes nothing', () => {
  const t = setup();
  try {
    writeLines(geminiFile(t.source), [
      geminiHeader('gem-session-dry'),
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Which guava service owns the ledger?', 'The guava-accounts service owns it.'),
    ]);
    const snapshot = () => fs.readdirSync(t.vaultRoot, { recursive: true }).sort().join('\n');
    const before = snapshot();

    const dry = sweep(t.vaultRoot, { harness: 'gemini', source: t.source, dryRun: true });
    assert.equal(dry.dry_run, true);
    assert.equal(dry.turns.would_import, 1);
    assert.equal(dry.turns.imported, undefined);
    assert.equal(snapshot(), before);
    assert.equal(eventFiles(t.vaultRoot).length, 0);
    assert.equal(fs.existsSync(path.join(t.vaultRoot, '.00system', 'sweep-state')), false);

    assert.equal(sweep(t.vaultRoot, { harness: 'gemini', source: t.source }).turns.imported, 1);
  } finally {
    t.done();
  }
});

// ================================================================ Codex

test('sweep imports Codex turns: typed prompt and final answer only', () => {
  const t = setup();
  try {
    writeLines(codexFile(t.source), [
      codexMeta('cdx-session-one'),
      ...codexTurn('turn-a', '2026-05-06T08:00:05.000Z', 'Why does the plum cache miss on restart?', 'The plum key is derived before config loads.'),
      ...codexTurn('turn-b', '2026-06-01T12:00:00.000Z', 'Patch the damson exporter to retry twice.', 'Patched: two retries with a short pause.'),
      // An aborted turn with no final answer has nothing worth keeping.
      { timestamp: '2026-06-01T12:30:00.000Z', type: 'event_msg', payload: { type: 'task_started', turn_id: 'turn-c' } },
      {
        timestamp: '2026-06-01T12:30:00.000Z', type: 'response_item',
        payload: {
          type: 'message', role: 'user', content: [{ type: 'input_text', text: 'Start the greengage audit now.' }],
          internal_chat_message_metadata_passthrough: { content_item_kinds: ['user.text'], turn_id: 'turn-c' },
        },
      },
      { timestamp: '2026-06-01T12:30:09.000Z', type: 'event_msg', payload: { type: 'turn_aborted', turn_id: 'turn-c' } },
    ]);
    writeLines(codexFile(t.source, 'rollout-fixture-sub.jsonl'), [
      codexMeta('cdx-child-one', { thread_source: 'subagent', source: { subagent: { thread_spawn: { depth: 1 } } } }),
      ...codexTurn('turn-z', '2026-05-06T08:00:05.000Z', 'Delegated: review the sloe module.', 'The sloe module looks fine.'),
    ]);

    const result = sweep(t.vaultRoot, { harness: 'codex', source: t.source, caller: 'reviewer' });
    assert.equal(result.sessions.seen, 2);
    assert.equal(result.sessions.subagent, 1);
    assert.equal(result.turns.imported, 2);
    assert.deepEqual(result.skipped, { no_final_reply: 1 });

    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    assert.match(recs[0].rel, /^sources\/events\/2026\/05\/codex-[a-f0-9]{12}-0001\.md$/);
    assert.match(recs[1].rel, /^sources\/events\/2026\/06\/codex-[a-f0-9]{12}-0002\.md$/);
    assert.equal(recs[0].metadata.harness, 'codex');
    assert.equal(recs[0].metadata.source_channel, 'import');
    assert.equal(recs[0].metadata.session_id, 'cdx-session-one');
    assert.equal(recs[0].metadata.event_at, '2026-05-06T08:00:05.000Z');
    assert.equal(recs[0].metadata.author.id, 'reviewer');
    assert.match(recs[0].raw, /## User\n\nWhy does the plum cache miss on restart\?\n\n## Assistant \(reviewer\)\n\nThe plum key is derived before config loads\./);
    for (const rec of recs) assert.doesNotMatch(rec.raw, NEVER_WRITTEN);
    assert.ok(recs.every(rec => !/sloe/.test(rec.raw)));

    assert.equal(sweep(t.vaultRoot, { harness: 'codex', source: t.source }).turns.imported, 0);
  } finally {
    t.done();
  }
});

test('a turn the hook already captured is not written again, and matching text alone suppresses nothing', () => {
  const t = setup();
  try {
    const hook = hookFor(t.vaultRoot);

    // 1. Same session and same turn id as the log: one turn, one record.
    hook({ hook_event_name: 'UserPromptSubmit', session_id: 'cdx-session-hooked', turn_id: 'turn-a', prompt: 'Why is the quince queue backing up?', event_at: '2026-05-06T08:00:05Z' });
    hook({ hook_event_name: 'Stop', session_id: 'cdx-session-hooked', turn_id: 'turn-a', last_assistant_message: 'A stuck consumer holds the quince lease.' });
    // 2. Same session, but the hook never saw a turn id. Nothing ties this record to a log turn.
    hook({ hook_event_name: 'UserPromptSubmit', session_id: 'cdx-session-hooked', prompt: 'Restart the medlar consumer cleanly.', event_at: '2026-05-06T08:10:00Z' });
    hook({ hook_event_name: 'Stop', session_id: 'cdx-session-hooked', last_assistant_message: 'Restarted the medlar consumer; lease released.' });
    assert.equal(eventFiles(t.vaultRoot).length, 2);

    writeLines(codexFile(t.source), [
      codexMeta('cdx-session-hooked'),
      ...codexTurn('turn-a', '2026-05-06T08:00:05.000Z', 'Why is the quince queue backing up?', 'A stuck consumer holds the quince lease.'),
      ...codexTurn('turn-b', '2026-05-06T08:10:00.000Z', 'Restart the medlar consumer cleanly.', 'Restarted the medlar consumer; lease released.'),
      ...codexTurn('turn-d', '2026-05-06T08:30:00.000Z', 'Document the service-tree lease rules.', 'Documented them in the runbook section.'),
    ]);

    const result = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(result.skipped.already_captured, 1);
    // The id-less hook record is a duplicate of turn-b by design: text is never an identity.
    assert.equal(result.turns.imported, 2);

    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 4);
    assert.equal(recs.filter(rec => rec.raw.includes('quince queue')).length, 1);
    assert.equal(recs.filter(rec => rec.raw.includes('medlar consumer cleanly')).length, 2);
    assert.deepEqual(recs.filter(rec => rec.metadata.source_channel === 'import').map(rec => rec.rel.slice(-7)), ['0003.md', '0004.md']);

    // Hook capture keeps working on the same session after a sweep.
    const later = hook({ hook_event_name: 'UserPromptSubmit', session_id: 'cdx-session-hooked', turn_id: 'turn-e', prompt: 'Close out the whitebeam ticket.', event_at: '2026-05-06T09:00:00Z' });
    assert.equal(later.state, 'staged');
    assert.match(later.path, /-0005\.md$/);
  } finally {
    t.done();
  }
});

// ================================================================ Antigravity

test('sweep imports Antigravity turns, never a RUNNING tail, then imports the turn once it has a final reply', () => {
  const t = setup();
  try {
    const file = antigravityFile(t.source, 'conv-fixture-one');
    writeLines(file, [
      agInput(0, '2026-07-08T14:00:00Z', 'Plan the kumquat migration in two passes.'),
      ...agWork(1, '2026-07-08T14:00:10Z'),
      ...agReply(5, '2026-07-08T14:01:00Z', 'Pass one copies kumquat rows; pass two flips the reader.'),
      agInput(7, '2026-08-01T09:00:00Z', 'Now check the satsuma indexes for drift.'),
      ...agWork(8, '2026-08-01T09:00:10Z'),
      {
        step_index: 12, source: 'MODEL', type: 'PLANNER_RESPONSE', status: 'RUNNING', created_at: '2026-08-01T09:00:20Z',
        content: 'FIXTURE-INTERIM-NARRATION', thinking: 'FIXTURE-THOUGHT', tool_calls: [{ name: 'view_file', args: { path: 'FIXTURE-TOOL-ARGS' } }],
      },
    ]);
    // The truncated sibling stream must be ignored.
    writeLines(path.join(path.dirname(file), 'transcript.jsonl'), [agInput(0, '2026-07-08T14:00:00Z', 'FIXTURE-TOOL-RESULT truncated sibling')]);

    const first = sweep(t.vaultRoot, { harness: 'antigravity', source: t.source });
    assert.equal(first.harness, 'antigravity');
    assert.equal(first.record_harness, 't3-antigravity');
    assert.equal(first.sessions.seen, 1);
    assert.equal(first.turns.imported, 1);
    assert.deepEqual(first.skipped, { no_final_reply: 1 });

    let recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.match(recs[0].rel, /^sources\/events\/2026\/07\/t3-antigravity-[a-f0-9]{12}-0001\.md$/);
    assert.equal(recs[0].metadata.harness, 't3-antigravity');
    assert.equal(recs[0].metadata.source_channel, 'import');
    assert.equal(recs[0].metadata.session_id, 'conv-fixture-one');
    assert.equal(recs[0].metadata.event_at, '2026-07-08T14:00:00.000Z');
    assert.ok(recs[0].metadata.sources.includes('sweep:antigravity'));
    assert.match(recs[0].raw, /## User\n\nPlan the kumquat migration in two passes\.\n\n## Assistant \(builder\)\n\nPass one copies kumquat rows; pass two flips the reader\./);
    assert.doesNotMatch(recs[0].raw, NEVER_WRITTEN);
    assert.doesNotMatch(recs[0].raw, /USER_REQUEST|ADDITIONAL_METADATA/);

    // Nothing changed: the unfinished turn is still unfinished, and nothing is rewritten.
    const idle = sweep(t.vaultRoot, { harness: 'antigravity', source: t.source });
    assert.equal(idle.turns.imported, 0);
    assert.equal(records(t.vaultRoot).length, 1);

    appendLines(file, [
      { step_index: 13, source: 'MODEL', type: 'VIEW_FILE', status: 'DONE', created_at: '2026-08-01T09:00:30Z', content: 'FIXTURE-TOOL-RESULT' },
      ...agReply(14, '2026-08-01T09:01:00Z', 'Two satsuma indexes drifted; both are rebuilt.'),
    ]);
    const second = sweep(t.vaultRoot, { harness: 'antigravity', source: t.source });
    assert.equal(second.turns.imported, 1);
    assert.equal(second.skipped.already_imported, 1);
    recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    assert.match(recs[1].rel, /^sources\/events\/2026\/08\/t3-antigravity-[a-f0-9]{12}-0002\.md$/);
    assert.match(recs[1].raw, /Two satsuma indexes drifted; both are rebuilt\./);
    for (const rec of recs) assert.doesNotMatch(rec.raw, NEVER_WRITTEN);

    assert.equal(sweep(t.vaultRoot, { harness: 'antigravity', source: t.source }).sessions.unchanged, 1);
  } finally {
    t.done();
  }
});

test('sweep skips Antigravity conversations a parent spawned, and accepts a brain directory as --source', () => {
  const t = setup();
  try {
    const parent = antigravityFile(t.source, 'conv-parent');
    writeLines(parent, [
      agInput(0, '2026-07-08T14:00:00Z', 'Split the tangerine report across helpers.'),
      ...agReply(1, '2026-07-08T14:05:00Z', 'Split into three helper tasks and merged the results.'),
    ]);
    const subagents = path.join(path.dirname(path.dirname(parent)), 'subagents');
    fs.mkdirSync(subagents, { recursive: true });
    fs.writeFileSync(path.join(subagents, 'helper-one.json'), JSON.stringify({ conversationId: 'conv-child', name: 'helper-one' }));
    fs.writeFileSync(path.join(subagents, 'broken.json'), '{not json');
    writeLines(antigravityFile(t.source, 'conv-child'), [
      agInput(0, '2026-07-08T14:01:00Z', 'Delegated: summarize the clementine section.'),
      ...agReply(1, '2026-07-08T14:02:00Z', 'The clementine section covers intake only.'),
    ]);

    const brain = path.join(t.source, '0'.repeat(64), 'antigravity-acp', 'brain');
    const result = sweep(t.vaultRoot, { harness: 'antigravity', source: brain });
    assert.equal(result.sessions.seen, 2);
    assert.equal(result.sessions.subagent, 1);
    assert.equal(result.turns.imported, 1);
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.doesNotMatch(recs[0].raw, /clementine/);

    // Same logs reached through the install root: nothing new.
    const again = sweep(t.vaultRoot, { harness: 'antigravity', source: t.source });
    assert.equal(again.turns.imported, 0);
    assert.equal(records(t.vaultRoot).length, 1);
  } finally {
    t.done();
  }
});

// ================================================================ Vault consistency and CLI

test('after a sweep the index is consistent and imported turns are searchable', () => {
  const t = setup();
  try {
    const gem = path.join(t.source, 'gem');
    const cdx = path.join(t.source, 'cdx');
    const ag = path.join(t.source, 'ag');
    writeLines(geminiFile(gem), [
      geminiHeader('gem-session-search'),
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Where is the persimmon-lantern-31 flag read?', 'In the lantern bootstrap module.'),
    ]);
    writeLines(codexFile(cdx), [
      codexMeta('cdx-session-search'),
      ...codexTurn('turn-a', '2026-05-06T08:00:05.000Z', 'Rename the loquat-harbor-58 setting.', 'Renamed it and kept the old name as an alias.'),
    ]);
    writeLines(antigravityFile(ag, 'conv-search'), [
      agInput(0, '2026-07-08T14:00:00Z', 'Describe the yuzu-compass-76 rollout.'),
      ...agReply(1, '2026-07-08T14:05:00Z', 'It ships to one region first, then everywhere.'),
    ]);

    assert.equal(sweep(t.vaultRoot, { harness: 'gemini', source: gem }).turns.imported, 1);
    assert.equal(sweep(t.vaultRoot, { harness: 'codex', source: cdx }).turns.imported, 1);
    assert.equal(sweep(t.vaultRoot, { harness: 'antigravity', source: ag }).turns.imported, 1);

    const health = checkVault(t.vaultRoot, false);
    assert.equal(health.state, 'ready');
    assert.equal(health.quarantine.length, 0);
    const reindexed = checkVault(t.vaultRoot, true);
    assert.equal(reindexed.state, 'ready');
    assert.equal(reindexed.quarantine.length, 0);

    // The same search path the MCP recall_search tool uses.
    const vault = createVault(t.vaultRoot, 'builder');
    for (const [query, harness] of [['persimmon-lantern-31', 'gemini'], ['loquat-harbor-58', 'codex'], ['yuzu-compass-76', 't3-antigravity']]) {
      const found = vault.search({ query });
      assert.equal(found.state, 'matched', query);
      assert.match(found.results[0].path, new RegExp(`^sources/events/\\d{4}/\\d{2}/${harness}-`));
    }
  } finally {
    t.done();
  }
});

test('memory sweep CLI: help text, summary output, flag validation', () => {
  const t = setup();
  try {
    const run = args => spawnSync(process.execPath, ['--no-warnings=ExperimentalWarning', INDEX_JS, 'memory', ...args], {
      encoding: 'utf8',
      env: { ...process.env, ZEROSYSTEM_WORKER: '', ZEROSYSTEM_CAPTURE_DISABLE: '', ZEROSYSTEM_CONFIG: path.join(t.base, 'config.json') },
    });

    const help = run(['--help']);
    assert.match(help.stdout + help.stderr, /memory sweep \[--root <path>\] --harness <gemini\|codex\|antigravity>/);
    assert.deepEqual(ADAPTER_NAMES, ['gemini', 'codex', 'antigravity']);

    const file = geminiFile(t.source);
    writeLines(file, [
      geminiHeader('gem-session-cli'),
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Which nectarine job writes the digest?', 'The nightly nectarine-digest job writes it.'),
    ]);
    // Age the log past the quiet window so the CLI treats its last turn as finished.
    const old = new Date(Date.now() - 10 * 60 * 1000);
    fs.utimesSync(file, old, old);

    const dry = run(['sweep', '--root', t.vaultRoot, '--harness', 'gemini', '--source', t.source, '--dry-run']);
    assert.equal(dry.status, 0, dry.stderr);
    assert.equal(JSON.parse(dry.stdout).turns.would_import, 1);
    assert.equal(eventFiles(t.vaultRoot).length, 0);

    const real = run(['sweep', '--root', t.vaultRoot, '--harness', 'gemini', '--source', t.source, '--since', '2026-01-01']);
    assert.equal(real.status, 0, real.stderr);
    const summary = JSON.parse(real.stdout);
    assert.equal(summary.state, 'ok');
    assert.equal(summary.sessions.seen, 1);
    assert.equal(summary.turns.imported, 1);
    assert.equal(eventFiles(t.vaultRoot).length, 1);

    for (const bad of [
      ['sweep', '--root', t.vaultRoot],
      ['sweep', '--root', t.vaultRoot, '--harness', 'claude'],
      ['sweep', '--root', t.vaultRoot, '--harness', 'gemini', '--source', path.join(t.base, 'missing')],
      ['sweep', '--root', t.vaultRoot, '--harness', 'gemini', '--source', t.source, '--since', 'yesterday-ish'],
      ['sweep', '--root', t.vaultRoot, '--harness', 'gemini', '--source', t.source, '--caller', 'Not A Slug'],
    ]) {
      const res = run(bad);
      assert.notEqual(res.status, 0, bad.join(' '));
    }
    assert.equal(eventFiles(t.vaultRoot).length, 1);
  } finally {
    t.done();
  }
});

// ================================================================ Review round 1 regressions

test('repeat prompts are distinct turns: matching text never suppresses an import', () => {
  const t = setup();
  try {
    // Same session: the hook saw turn-a. turn-b repeats the prompt word for word.
    hookTurn(t.vaultRoot, 'cdx-repeat', 'turn-a', AT, 'yes', ANSWER);
    writeLines(codexFile(t.source), [
      codexMeta('cdx-repeat'),
      ...codexPlain('turn-a', AT, 'yes', ANSWER),
      ...codexPlain('turn-b', '2026-05-06T08:01:00.000Z', 'yes', 'A different decision: pause the damson job instead.'),
    ]);
    // Another session entirely, same prompt text, minutes apart.
    hookTurn(t.vaultRoot, 'unrelated-thread', 'turn-x', AT, 'continue', ANSWER);
    writeLines(codexFile(t.source, 'rollout-fixture-two.jsonl'), [
      codexMeta('cdx-repeat-other'),
      ...codexPlain('turn-y', '2026-05-06T08:02:00.000Z', 'continue', 'A different decision in a different session.'),
    ]);

    const result = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(result.turns.imported, 2);
    assert.deepEqual(result.skipped, { already_captured: 1 });
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 4);
    assert.equal(recs.filter(rec => rec.raw.includes('pause the damson job')).length, 1);
    assert.equal(recs.filter(rec => rec.raw.includes('different session')).length, 1);
  } finally {
    t.done();
  }
});

test('a late hook for a turn the sweep imported writes no second record and rewrites nothing', () => {
  const t = setup();
  try {
    writeLines(codexFile(t.source), [codexMeta('cdx-late'), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    assert.equal(sweep(t.vaultRoot, { harness: 'codex', source: t.source }).turns.imported, 1);
    const [imported] = records(t.vaultRoot);

    // A Stop that names no turn cannot be tied to the import: it gets a record of its own.
    const bare = hookFor(t.vaultRoot)({ hook_event_name: 'Stop', session_id: 'cdx-bare', last_assistant_message: ANSWER });
    assert.equal(bare.state, 'committed');
    fs.unlinkSync(path.join(t.vaultRoot, bare.path));

    // The SAME turn, submitted by the hook after the sweep.
    const [staged, stopped] = hookTurn(t.vaultRoot, 'cdx-late', 'turn-a', AT, ASK, ANSWER);
    assert.equal(staged.state, 'already_imported');
    assert.equal(stopped.state, 'already_imported');
    assert.equal(stopped.path, imported.rel);
    let recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.equal(recs[0].raw, imported.raw);
    assert.equal(recs[0].metadata.source_channel, 'import');

    // The same turn again, from a hook that names the session differently.
    const [aliasStaged, aliasStopped] = hookTurn(t.vaultRoot, 'thread-alias', 'turn-a', AT, ASK, ANSWER);
    assert.equal(aliasStaged.state, 'already_imported');
    assert.equal(aliasStopped.state, 'already_imported');
    assert.equal(records(t.vaultRoot).length, 1);

    // A turn id that merely repeats in another session, with other text, is another turn.
    const [otherStaged, otherStopped] = hookTurn(t.vaultRoot, 'thread-other', 'turn-a', AT, 'Rename the bullace exporter flag.', 'The decision: it is now called bullace_export.');
    assert.equal(otherStaged.state, 'staged');
    assert.equal(otherStopped.state, 'committed');

    // A hook with another turn id, or none, cannot be tied to the import: a duplicate, by design.
    assert.equal(hookTurn(t.vaultRoot, 'cdx-late', 'turn-renamed', AT, ASK, ANSWER)[1].state, 'committed');
    assert.equal(hookTurn(t.vaultRoot, 'cdx-late', null, AT, ASK, ANSWER)[1].state, 'committed');
    recs = records(t.vaultRoot);
    assert.equal(recs.length, 4);
    assert.equal(recs.find(rec => rec.rel === imported.rel).raw, imported.raw);
    assert.equal(recs.filter(rec => rec.metadata.source_channel === 'import').length, 1);

    // Nothing above is owed to the sweep, and nothing is imported twice.
    const again = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(again.turns.imported, 0);
    assert.equal(records(t.vaultRoot).length, 4);
  } finally {
    t.done();
  }
});

test('a staged hook record is not a finished turn: the sweep neither imports it nor settles past it', () => {
  const t = setup();
  try {
    const hook = hookFor(t.vaultRoot);
    hook({ hook_event_name: 'UserPromptSubmit', session_id: 'cdx-flight', turn_id: 'turn-a', prompt: ASK, event_at: AT });
    writeLines(codexFile(t.source), [codexMeta('cdx-flight'), ...codexPlain('turn-a', AT, ASK, ANSWER)]);

    const first = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(first.turns.imported, 0);
    assert.deepEqual(first.skipped, { hook_in_flight: 1 });
    const second = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(second.sessions.unchanged, 0);
    assert.deepEqual(second.skipped, { hook_in_flight: 1 });
    assert.equal(records(t.vaultRoot)[0].metadata.status, 'in_flight');

    // The hook finishes its own turn. The sweep then has nothing to add and can settle.
    assert.equal(hook({ hook_event_name: 'Stop', session_id: 'cdx-flight', turn_id: 'turn-a', last_assistant_message: ANSWER }).state, 'committed');
    const third = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.deepEqual(third.skipped, { already_captured: 1 });
    assert.equal(sweep(t.vaultRoot, { harness: 'codex', source: t.source }).sessions.unchanged, 1);
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.equal(recs[0].metadata.source_channel, 'hook_turn');
  } finally {
    t.done();
  }
});

test('the same turn is found across sessions and across month directories', () => {
  const t = setup();
  try {
    // The hook files the turn in May under a thread name. The log dates it in April.
    hookTurn(t.vaultRoot, 'thread-name', 'turn-a', '2026-05-01T00:00:02Z', ASK, ANSWER);
    writeLines(codexFile(t.source), [codexMeta('cdx-months'), ...codexPlain('turn-a', '2026-04-30T23:59:59.000Z', ASK, ANSWER)]);

    const dry = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun: true });
    assert.equal(dry.turns.would_import, 0);
    assert.deepEqual(dry.skipped, { already_captured: 1 });

    const result = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(result.turns.imported, 0);
    assert.deepEqual(result.skipped, { already_captured: 1 });
    const files = eventFiles(t.vaultRoot);
    assert.equal(files.length, 1);
    assert.match(files[0], /^sources\/events\/2026\/05\//);
    assert.equal(sweep(t.vaultRoot, { harness: 'codex', source: t.source }).sessions.unchanged, 1);
  } finally {
    t.done();
  }
});

test('hook and sweep serialize on one lock: a hook racing the publish cannot write a second record', () => {
  const t = setup();
  try {
    writeLines(codexFile(t.source), [codexMeta('cdx-race'), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    const link = fs.linkSync;
    let refused = null;
    fs.linkSync = (from, to) => {
      if (refused === null && String(to).includes('/sources/events/')) {
        refused = false;
        // A hook for the same turn, under another session name, arrives while the sweep publishes.
        try {
          hookTurn(t.vaultRoot, 'thread-alias', 'turn-a', AT, ASK, ANSWER);
        } catch (error) {
          refused = error instanceof VaultError && /capture turn identity lock timed out/.test(error.message);
        }
      }
      return link(from, to);
    };
    let result;
    try {
      result = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    } finally {
      fs.linkSync = link;
    }
    assert.equal(refused, true, 'the hook must wait for the lock the sweep holds');
    assert.equal(result.turns.imported, 1);

    // Once the sweep lets go, the waiting hook finds the turn already there.
    assert.deepEqual(hookTurn(t.vaultRoot, 'thread-alias', 'turn-a', AT, ASK, ANSWER).map(r => r.state), ['already_imported', 'already_imported']);
    assert.equal(eventFiles(t.vaultRoot).length, 1);
  } finally {
    t.done();
  }
});

test('an interrupted turn has no final reply: narration and RUNNING steps are never imported', () => {
  const t = setup();
  try {
    const gem = path.join(t.source, 'gem');
    const cdx = path.join(t.source, 'cdx');
    const ag = path.join(t.source, 'ag');
    const next = 'Describe the second mirabelle policy.';

    // Gemini: the model narrated beside a tool call, then the person typed again.
    writeLines(geminiFile(gem), [
      geminiHeader('gem-interrupted'),
      { id: 'u1', timestamp: AT, type: 'user', content: [{ text: ASK }] },
      { id: 'a1', timestamp: AT, type: 'gemini', content: NARRATION, toolCalls: [{ name: 'run_shell' }] },
      { id: 'u2', timestamp: AT, type: 'user', content: [{ text: next }] },
      { id: 'a2', timestamp: AT, type: 'gemini', content: ANSWER },
    ]);
    const g = sweep(t.vaultRoot, { harness: 'gemini', source: gem });
    assert.equal(g.turns.imported, 1);
    assert.deepEqual(g.skipped, { no_final_reply: 1 });

    // Codex: the completion event only repeats a commentary message.
    writeLines(codexFile(cdx), [
      codexMeta('cdx-commentary'),
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_started', turn_id: 'turn-a' } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'user_message', message: ASK } },
      { timestamp: AT, type: 'response_item', payload: { type: 'message', role: 'assistant', phase: 'commentary', content: [{ type: 'output_text', text: NARRATION }] } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_complete', turn_id: 'turn-a', last_agent_message: NARRATION } },
    ]);
    const c = sweep(t.vaultRoot, { harness: 'codex', source: cdx });
    assert.equal(c.turns.imported, 0);
    assert.deepEqual(c.skipped, { no_final_reply: 1 });

    // Antigravity: narration with a tool call, an error, then a new prompt.
    writeLines(antigravityFile(ag, 'conv-interrupted'), [
      agInput(1, AT, ASK),
      { step_index: 2, type: 'PLANNER_RESPONSE', status: 'DONE', created_at: AT, content: NARRATION, tool_calls: [{ name: 'view_file' }] },
      { step_index: 3, type: 'ERROR_MESSAGE', status: 'DONE', created_at: AT, content: 'FIXTURE-SYSTEM-BODY' },
      agInput(4, AT, next),
      { step_index: 5, type: 'PLANNER_RESPONSE', status: 'DONE', created_at: AT, content: ANSWER },
    ]);
    // Antigravity: a reply still marked RUNNING, in a log nobody has touched for a day.
    const stale = antigravityFile(ag, 'conv-stale');
    writeLines(stale, [
      agInput(1, AT, ASK),
      { step_index: 2, type: 'PLANNER_RESPONSE', status: 'RUNNING', created_at: AT, content: NARRATION },
    ]);
    fs.utimesSync(stale, new Date(AT), new Date(AT));
    const a = sweepSessions(t.vaultRoot, { harness: 'antigravity', source: ag, env: {}, quietMs: 0, now: Date.parse(AT) + 25 * 60 * 60 * 1000 });
    assert.equal(a.turns.imported, 1);
    assert.deepEqual(a.skipped, { no_final_reply: 2 });

    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    for (const rec of recs) {
      assert.ok(rec.raw.includes(next) && rec.raw.includes(ANSWER));
      assert.ok(!rec.raw.includes(NARRATION) && !rec.raw.includes(ASK));
    }
  } finally {
    t.done();
  }
});

test('bytes that arrive while a log is being read are never published, and the corrected reply is', () => {
  const t = setup();
  try {
    const file = geminiFile(t.source);
    writeLines(file, [geminiHeader('gem-appending'), { id: 'u1', timestamp: AT, type: 'user', content: [{ text: ASK }] }]);
    const old = new Date(AT);
    fs.utimesSync(file, old, old);
    const inode = fs.statSync(file).ino;
    const read = fs.readSync;
    let injected = false;
    fs.readSync = (fd, ...args) => {
      if (!injected && fs.fstatSync(fd).ino === inode) {
        injected = true;
        appendLines(file, [{ id: 'a1', timestamp: AT, type: 'gemini', content: NARRATION }]);
      }
      return read(fd, ...args);
    };
    let first;
    try {
      first = sweepSessions(t.vaultRoot, { harness: 'gemini', source: t.source, env: {}, quietMs: 60_000 });
    } finally {
      fs.readSync = read;
    }
    assert.equal(injected, true);
    assert.equal(first.turns.imported, 0);
    assert.equal(first.sessions.changed, 1);
    assert.equal(eventFiles(t.vaultRoot).length, 0);

    // The writer replaces the interim text under the same message id, then goes quiet.
    appendLines(file, [{ id: 'a1', timestamp: AT, type: 'gemini', content: ANSWER }]);
    fs.utimesSync(file, old, old);
    const second = sweepSessions(t.vaultRoot, { harness: 'gemini', source: t.source, env: {}, quietMs: 60_000 });
    assert.equal(second.turns.imported, 1);
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.ok(recs[0].raw.includes(ANSWER) && !recs[0].raw.includes(NARRATION));
  } finally {
    t.done();
  }
});

test('the credential screen runs on the full text, before any truncation', () => {
  const t = setup();
  try {
    // Shaped like a cloud access key id, placed just past the capture limit. Not a real key.
    const fake = 'AKIA' + 'Z'.repeat(16);
    const long = `${'x'.repeat(59_989)} ${fake}`;
    writeLines(codexFile(t.source), [
      codexMeta('cdx-credentials'),
      ...codexPlain('turn-a', AT, ASK, long),
      ...codexPlain('turn-b', AT, long, ANSWER),
      ...codexPlain('turn-c', AT, ASK, 'password = fixture-only-not-real'),
    ]);
    const result = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(result.turns.imported, 0);
    assert.deepEqual(result.skipped, { possible_credential: 3 });
    assert.equal(eventFiles(t.vaultRoot).length, 0);
  } finally {
    t.done();
  }
});

test('only typed user text and typed answer text are imported: injected items and non-text parts are dropped', () => {
  const t = setup();
  try {
    const cdx = path.join(t.source, 'cdx');
    const ag = path.join(t.source, 'ag');
    writeLines(codexFile(cdx), [
      codexMeta('cdx-injection'),
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_started', turn_id: 'turn-a' } },
      // A user item with no label is an instruction the harness injected.
      { timestamp: AT, type: 'response_item', payload: { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'FIXTURE-AGENTS-INSTRUCTIONS' }] } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'user_message', message: ASK } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_complete', turn_id: 'turn-a', last_agent_message: ANSWER } },
      // A turn that holds nothing but an injected item has no prompt at all.
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_started', turn_id: 'turn-b' } },
      { timestamp: AT, type: 'response_item', payload: { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'FIXTURE-AGENTS-INSTRUCTIONS' }] } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_complete', turn_id: 'turn-b', last_agent_message: ANSWER } },
    ]);
    const c = sweep(t.vaultRoot, { harness: 'codex', source: cdx });
    assert.equal(c.turns.imported, 1);
    assert.deepEqual(c.skipped, { injected_preamble: 1 });

    writeLines(antigravityFile(ag, 'conv-parts'), [
      agInput(1, AT, ASK),
      {
        step_index: 2, type: 'PLANNER_RESPONSE', status: 'DONE', created_at: AT,
        content: [{ type: 'thinking', text: 'FIXTURE-THOUGHT' }, { type: 'tool_result', text: 'FIXTURE-TOOL-RESULT' }, { type: 'text', text: ANSWER }],
      },
    ]);
    assert.equal(sweep(t.vaultRoot, { harness: 'antigravity', source: ag }).turns.imported, 1);

    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    for (const rec of recs) {
      assert.match(rec.raw, /## User\n\nDescribe the greengage retry policy\.\n\n## Assistant \(builder\)\n\nThe final decision is to retry the greengage job twice\.\n/);
      assert.doesNotMatch(rec.raw, NEVER_WRITTEN);
    }
  } finally {
    t.done();
  }
});

test('a settled cursor is honored only while its records exist; a collided publish stays retryable', () => {
  const t = setup();
  try {
    writeLines(codexFile(t.source), [codexMeta('cdx-lost'), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    const run = () => sweep(t.vaultRoot, { harness: 'codex', source: t.source });

    // Something takes the record name between the existence check and the publish.
    const link = fs.linkSync;
    fs.linkSync = (from, to) => {
      if (String(to).includes('/sources/events/')) fs.writeFileSync(to, 'synthetic occupant', { flag: 'wx' });
      return link(from, to);
    };
    let collided;
    try {
      collided = run();
    } finally {
      fs.linkSync = link;
    }
    assert.equal(collided.turns.imported, 0);
    assert.deepEqual(collided.skipped, { publish_collision: 1 });
    const occupant = eventFiles(t.vaultRoot)[0];
    assert.equal(fs.readFileSync(path.join(t.vaultRoot, occupant), 'utf8'), 'synthetic occupant');

    const retried = run();
    assert.equal(retried.sessions.unchanged, 0);
    assert.equal(retried.turns.imported, 1);
    fs.unlinkSync(path.join(t.vaultRoot, occupant));
    assert.equal(run().sessions.unchanged, 1);

    // The record disappears. The log has not changed, but the cursor no longer stands for anything.
    const [record] = eventFiles(t.vaultRoot);
    fs.unlinkSync(path.join(t.vaultRoot, record));
    const restored = run();
    assert.equal(restored.sessions.unchanged, 0);
    assert.equal(restored.turns.imported, 1);
    assert.equal(records(t.vaultRoot).length, 1);
  } finally {
    t.done();
  }
});

test('a crash before the cursor is written loses nothing and duplicates nothing', () => {
  const t = setup();
  try {
    writeLines(codexFile(t.source), [codexMeta('cdx-crash'), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    const rename = fs.renameSync;
    fs.renameSync = (from, to) => {
      if (String(to).includes('/sweep-state/') && String(to).endsWith('.json')) throw new Error('injected crash');
      return rename(from, to);
    };
    let first;
    try {
      first = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    } finally {
      fs.renameSync = rename;
    }
    assert.equal(first.state, 'partial');
    assert.equal(eventFiles(t.vaultRoot).length, 1);

    const second = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.deepEqual(second.skipped, { already_imported: 1 });
    assert.equal(eventFiles(t.vaultRoot).length, 1);
    // The identity the crash left unwritten is repaired, so a late hook still finds the import.
    assert.equal(hookTurn(t.vaultRoot, 'thread-alias', 'turn-a', AT, ASK, ANSWER)[1].state, 'already_imported');
    assert.equal(eventFiles(t.vaultRoot).length, 1);
  } finally {
    t.done();
  }
});

test('one bad timestamp skips one turn, and a Codex turn is dated by its prompt', () => {
  const t = setup();
  try {
    writeLines(codexFile(t.source), [
      codexMeta('cdx-dates'),
      // Parses as a number, but no calendar holds it.
      ...codexPlain('turn-a', 9_000_000_000_000_000, ASK, ANSWER),
      ...codexPlain('turn-b', 'not a date', ASK, ANSWER),
      // The turn opens a moment before midnight; the prompt is typed after it.
      { timestamp: '2026-04-30T23:59:59.000Z', type: 'event_msg', payload: { type: 'task_started', turn_id: 'turn-c' } },
      { timestamp: '2026-05-01T00:00:01.000Z', type: 'event_msg', payload: { type: 'user_message', message: ASK } },
      { timestamp: '2026-05-01T00:00:09.000Z', type: 'event_msg', payload: { type: 'task_complete', turn_id: 'turn-c', last_agent_message: ANSWER } },
    ]);
    const result = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(result.state, 'ok');
    assert.equal(result.sessions.failed, 0);
    assert.equal(result.turns.imported, 1);
    assert.deepEqual(result.skipped, { bad_timestamp: 2 });
    const recs = records(t.vaultRoot);
    assert.match(recs[0].rel, /^sources\/events\/2026\/05\//);
    assert.equal(recs[0].metadata.event_at, '2026-05-01T00:00:01.000Z');
  } finally {
    t.done();
  }
});

test('the gemini record harness does not widen signed capture', () => {
  const t = setup();
  try {
    const { generateKeyPairSync, sign } = require('node:crypto');
    const keys = generateKeyPairSync('ed25519');
    const publicKey = keys.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
    const principal = 'fixture-hook';
    const input = { schema: 1, harness: 'gemini', session: 'fixture-session', event: 'fixture-event', origin: 'assistant_final', event_at: AT, text: ANSWER };
    const signed = JSON.stringify(['00system capture v2', principal, input.harness, input.session, input.event, input.origin, input.event_at, null, hash(input.text)]);
    const signature = sign(null, Buffer.from(signed), keys.privateKey).toString('base64');
    const policyFile = path.join(t.vaultRoot, 'crew', 'registrations.json');
    const policy = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
    policy.callers.push({
      name: principal, synth: 'builder', scopes: ['sources'], hook: { harness: 'gemini', public_key: publicKey },
      writer: { state: 'active', channel: 'hook', author: { id: 'builder', role: 'assistant' }, authority: 'assistant_report' },
    });
    fs.writeFileSync(policyFile, JSON.stringify(policy));
    assert.throws(
      () => acceptSignedHook(t.vaultRoot, principal, { principal, payload: Buffer.from(JSON.stringify(input)).toString('base64'), signature }),
      /Invalid local caller registrations/,
    );
    assert.equal(eventFiles(t.vaultRoot).length, 0);
  } finally {
    t.done();
  }
});

test('a line over the cap is dropped wherever its newline falls', () => {
  const t = setup();
  try {
    const file = path.join(t.source, 'lines.jsonl');
    const big = JSON.stringify({ data: 'x'.repeat(16 * 1024 * 1024) });
    fs.writeFileSync(file, `${big}\n${JSON.stringify({ kept: 1 })}\n${big}`);
    const seen = [];
    const stats = readJsonLines(file, obj => seen.push(obj));
    assert.deepEqual(seen, [{ kept: 1 }]);
    assert.equal(stats.oversized, 2);
    assert.equal(stats.partialTail, true);
  } finally {
    t.done();
  }
});

test('a dry run of a 100 MB log fits in a 48 MiB heap', () => {
  const t = setup();
  try {
    const file = geminiFile(t.source);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const pad = 'q'.repeat(59_000);
    const fd = fs.openSync(file, 'w');
    try {
      fs.writeSync(fd, JSON.stringify(geminiHeader('gem-large')) + '\n');
      for (let i = 0; i < 900; i++) {
        fs.writeSync(fd, JSON.stringify({ id: `u${i}`, timestamp: AT, type: 'user', content: [{ text: pad }] }) + '\n');
        fs.writeSync(fd, JSON.stringify({ id: `a${i}`, timestamp: AT, type: 'gemini', content: pad }) + '\n');
      }
    } finally {
      fs.closeSync(fd);
    }
    fs.utimesSync(file, new Date(AT), new Date(AT));
    assert.ok(fs.statSync(file).size > 100 * 1024 * 1024);

    const dry = spawnSync(process.execPath, [
      '--no-warnings=ExperimentalWarning', '--max-old-space-size=48', INDEX_JS,
      'memory', 'sweep', '--root', t.vaultRoot, '--harness', 'gemini', '--source', t.source, '--dry-run',
    ], { encoding: 'utf8', env: { ...process.env, ZEROSYSTEM_WORKER: '', ZEROSYSTEM_CAPTURE_DISABLE: '', ZEROSYSTEM_CONFIG: path.join(t.base, 'config.json') } });
    assert.equal(dry.status, 0, dry.stderr.slice(0, 400));
    assert.equal(JSON.parse(dry.stdout).turns.would_import, 900);
  } finally {
    t.done();
  }
});

test('a rewind after an import keeps the imported record and imports what follows', () => {
  const t = setup();
  try {
    const file = geminiFile(t.source);
    writeLines(file, [
      geminiHeader('gem-rewound'),
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Explain the sloe retention window.', 'Thirty days, then the sloe rows are archived.'),
      ...geminiTurn(2, '2026-03-04T10:10:00.000Z', 'Shorten the sloe window to a week.', 'Shortened the sloe window to seven days.'),
    ]);
    assert.equal(sweep(t.vaultRoot, { harness: 'gemini', source: t.source }).turns.imported, 2);
    const before = records(t.vaultRoot);

    appendLines(file, [
      { $rewindTo: 'u2' },
      ...geminiTurn(3, '2026-03-04T10:20:00.000Z', 'Leave the sloe window alone after all.', 'Left the sloe window at thirty days.'),
    ]);
    const after = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(after.turns.imported, 1);
    assert.deepEqual(after.skipped, { already_imported: 1 });
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 3);
    // The vault is a record of what happened: the rewound turn was imported and stays as written.
    for (const rec of before) assert.equal(recs.find(r => r.rel === rec.rel).raw, rec.raw);
    assert.match(recs[2].raw, /Left the sloe window at thirty days\./);
  } finally {
    t.done();
  }
});

test('a dry run counts what a real run writes when a turn appears in more than one log', () => {
  const t = setup();
  try {
    const turns = [
      ...codexPlain('turn-a', AT, ASK, ANSWER),
      ...codexPlain('turn-b', '2026-05-06T08:05:00.000Z', 'Describe the medlar backoff policy.', 'The decision is a doubling medlar backoff.'),
    ];
    writeLines(codexFile(t.source), [codexMeta('cdx-original'), ...turns]);
    // A resumed copy of the same session, and a fork that carries the same turns under a new id.
    writeLines(codexFile(t.source, 'rollout-fixture-resumed.jsonl'), [codexMeta('cdx-original'), ...turns]);
    writeLines(codexFile(t.source, 'rollout-fixture-fork.jsonl'), [
      codexMeta('cdx-fork'), ...turns,
      ...codexPlain('turn-c', '2026-05-06T08:10:00.000Z', 'Describe the rowan alert policy.', 'The decision is a ten minute rowan alert.'),
    ]);

    const dry = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun: true });
    const real = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(real.turns.imported, 3);
    assert.equal(dry.turns.would_import, real.turns.imported);
    assert.deepEqual(dry.skipped, real.skipped);
    assert.equal(eventFiles(t.vaultRoot).length, 3);
  } finally {
    t.done();
  }
});
