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
const { sweepSessions, readJsonLines, stripInjected, ADAPTER_NAMES } = require('../lib/vault/sweep');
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
    assert.deepEqual(result.sessions, { seen: 1, swept: 1, subagent: 0, changed: 0, failed: 0 });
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

test('sweep is idempotent with no state of its own, and imports only new turns when a session grows', () => {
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

    // There is no cursor: the log is read again and the record on disk answers for the turn.
    for (const wipe of [false, true]) {
      if (wipe) fs.rmSync(path.join(t.vaultRoot, '.00system', 'sweep-state'), { recursive: true, force: true });
      const again = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
      assert.equal(again.sessions.swept, 1);
      assert.equal(again.turns.imported, 0);
      assert.deepEqual(again.skipped, { already_imported: 1 });
      assert.deepEqual(eventFiles(t.vaultRoot), before);
      assert.equal(fs.readFileSync(path.join(t.vaultRoot, before[0]), 'utf8'), beforeRaw);
    }
    assert.deepEqual(fs.readdirSync(path.join(t.vaultRoot, '.00system', 'sweep-state')), ['gemini.lock']);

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

    // The broken row sits in the first turn. What it said is not known, so that turn is not judged.
    const torn = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(torn.state, 'ok');
    assert.equal(torn.turns.imported, 0);
    assert.deepEqual(torn.skipped, { unreadable_row: 1, incomplete: 1 });
    assert.equal(torn.lines.malformed, 1);
    assert.equal(torn.lines.partial_tail, 1);
    assert.deepEqual(fs.readFileSync(file), sourceBefore, 'source log must never be modified');

    fs.appendFileSync(file, lastLine.slice(25) + '\n');
    const healed = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(healed.turns.imported, 1);
    assert.deepEqual(healed.skipped, { unreadable_row: 1 });
    assert.equal(healed.lines.partial_tail, 0);
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.match(recs[0].raw, /Sixty-four entries, flushed hourly\./);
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

    assert.deepEqual(sweep(t.vaultRoot, { harness: 'antigravity', source: t.source }).skipped.already_imported, 2);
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

test('a late hook never selects or rewrites an import: it writes a record of its own', () => {
  const t = setup();
  try {
    writeLines(codexFile(t.source), [codexMeta('cdx-late'), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    writeLines(codexFile(t.source, 'rollout-fixture-two.jsonl'), [codexMeta('cdx-bare'), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    assert.equal(sweep(t.vaultRoot, { harness: 'codex', source: t.source }).turns.imported, 2);
    const imports = records(t.vaultRoot);
    const unchanged = () => {
      for (const rec of imports) assert.equal(fs.readFileSync(path.join(t.vaultRoot, rec.rel), 'utf8'), rec.raw, 'an import is never rewritten');
    };
    const LATE = 'A late and different reply about the greengage job.';

    // A Stop that names the imported turn, in a session the hook never saw.
    const named = hookFor(t.vaultRoot)({ hook_event_name: 'Stop', session_id: 'cdx-late', turn_id: 'turn-a', last_assistant_message: LATE });
    assert.equal(named.state, 'committed');
    assert.equal(imports.some(rec => rec.rel === named.path), false);
    unchanged();

    // A Stop that names no turn, in a session whose newest record is an import.
    const bare = hookFor(t.vaultRoot)({ hook_event_name: 'Stop', session_id: 'cdx-bare', last_assistant_message: LATE });
    assert.equal(bare.state, 'committed');
    assert.equal(imports.some(rec => rec.rel === bare.path), false);
    unchanged();

    // Both phases of the same turn, after the sweep: the hook's own record, beside the import.
    const [staged, stopped] = hookTurn(t.vaultRoot, 'cdx-late', 'turn-a', AT, ASK, ANSWER);
    for (const result of [staged, stopped]) assert.equal(imports.some(rec => rec.rel === result.path), false);
    unchanged();

    const recs = records(t.vaultRoot);
    assert.equal(recs.filter(rec => rec.metadata.source_channel === 'import').length, 2);
    assert.ok(recs.length > 3);
    const count = recs.length;

    // The duplicates are accepted. Nothing more is imported for these turns.
    const again = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(again.turns.imported + again.turns.revised, 0);
    assert.equal(records(t.vaultRoot).length, count);
    unchanged();
    const health = checkVault(t.vaultRoot, false);
    assert.equal(health.state, 'ready');
    assert.equal(health.quarantine.length, 0);
  } finally {
    t.done();
  }
});

test('the sweep never touches a record that exists: complete hook, in-flight hook and earlier import stay byte-identical', () => {
  const t = setup();
  try {
    const hook = hookFor(t.vaultRoot);
    const file = codexFile(t.source);
    const turn = n => codexPlain(`turn-${n}`, `2026-05-06T08:0${n}:00.000Z`, `Describe the greengage policy number ${n}.`, `The final decision for policy ${n} is to retry twice.`);

    // An earlier import of turn 2, then a complete hook record of turn 1 and a hook record of
    // turn 3 that is stuck in flight: its Stop never came.
    writeLines(file, [codexMeta('cdx-overlap'), ...turn(2)]);
    assert.equal(sweep(t.vaultRoot, { harness: 'codex', source: t.source }).turns.imported, 1);
    assert.deepEqual(hookTurn(t.vaultRoot, 'cdx-overlap', 'turn-1', '2026-05-06T08:01:00.000Z', 'Describe the greengage policy number 1.', 'The final decision for policy 1 is to retry twice.').map(r => r.state), ['staged', 'committed']);
    assert.equal(hook({ hook_event_name: 'UserPromptSubmit', session_id: 'cdx-overlap', turn_id: 'turn-3', prompt: 'Describe the greengage policy number 3.', event_at: '2026-05-06T08:03:00.000Z' }).state, 'staged');

    const before = records(t.vaultRoot);
    assert.deepEqual(before.map(rec => `${rec.metadata.source_channel}/${rec.metadata.status}`).sort(), ['hook_turn/complete', 'hook_turn/in_flight', 'import/complete']);
    const stats = new Map(before.map(rec => [rec.rel, fs.statSync(path.join(t.vaultRoot, rec.rel))]));
    const untouched = () => {
      for (const rec of before) {
        const full = path.join(t.vaultRoot, rec.rel);
        assert.equal(fs.readFileSync(full, 'utf8'), rec.raw, `${rec.metadata.source_channel} record is byte-identical`);
        assert.equal(fs.statSync(full).mtimeMs, stats.get(rec.rel).mtimeMs);
        assert.equal(fs.statSync(full).ino, stats.get(rec.rel).ino);
      }
    };

    // The log now holds all three turns and a fourth. Turn 2 has a new final reply.
    writeLines(file, [
      codexMeta('cdx-overlap'), ...turn(1),
      ...codexPlain('turn-2', '2026-05-06T08:02:00.000Z', 'Describe the greengage policy number 2.', 'Correction: the final decision for policy 2 is to retry once.'),
      ...turn(3), ...turn(4),
    ]);
    const dry = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun: true });
    assert.deepEqual(dry.turns, { would_import: 2, would_revise: 1, skipped: 1 });
    untouched();
    assert.equal(records(t.vaultRoot).length, 3);

    const real = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.deepEqual(real.turns, { imported: 2, revised: 1, skipped: 1 });
    assert.deepEqual(real.skipped, { already_captured: 1 });
    untouched();

    // The in-flight turn is its own import record, beside the hook's. A duplicate, never a rewrite.
    const after = records(t.vaultRoot);
    assert.equal(after.length, 6);
    const added = after.filter(rec => !stats.has(rec.rel));
    assert.equal(added.every(rec => rec.metadata.source_channel === 'import' && rec.metadata.status === 'complete'), true);
    assert.equal(added.filter(rec => rec.raw.includes('policy number 3.')).length, 1);
    assert.equal(added.filter(rec => rec.metadata.sources.some(source => source.startsWith('revision-of:'))).length, 1);
    const ledger = path.join(t.vaultRoot, '.00system', 'capture-ledger.jsonl');
    if (fs.existsSync(ledger)) assert.doesNotMatch(fs.readFileSync(ledger, 'utf8'), /sweep/);

    // A second run over the unchanged log writes nothing.
    const again = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.deepEqual(again.turns, { imported: 0, revised: 0, skipped: 4 });
    assert.deepEqual(again.skipped, { already_captured: 1, already_imported: 3 });
    assert.deepEqual(records(t.vaultRoot).map(rec => rec.raw), after.map(rec => rec.raw));
    untouched();

    // The hook can still finish its own stuck record, and the imports stay as they are.
    const late = hook({ hook_event_name: 'Stop', session_id: 'cdx-overlap', turn_id: 'turn-3', last_assistant_message: 'The final decision for policy 3 is to retry twice.' });
    assert.equal(late.state, 'committed');
    assert.equal(late.path, before.find(rec => rec.metadata.status === 'in_flight').rel);
    for (const rec of added) assert.equal(fs.readFileSync(path.join(t.vaultRoot, rec.rel), 'utf8'), rec.raw);
    assert.equal(records(t.vaultRoot).length, 6);
    const health = checkVault(t.vaultRoot, false);
    assert.equal(health.state, 'ready');
    assert.equal(health.quarantine.length, 0);
  } finally {
    t.done();
  }
});

test('a second run over unchanged logs writes nothing, for every harness', () => {
  const t = setup();
  try {
    const sources = {
      gemini: path.join(t.source, 'gemini'),
      codex: path.join(t.source, 'codex'),
      antigravity: path.join(t.source, 'antigravity'),
    };
    writeLines(geminiFile(sources.gemini), [geminiHeader('gem-twice'), ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Where does the quince cache live?', 'The quince cache lives in the state directory.')]);
    writeLines(codexFile(sources.codex), [codexMeta('cdx-twice'), ...codexTurn('turn-a', AT, ASK, ANSWER), ...codexPlain('turn-b', AT_B, ASK_B, ANSWER_B)]);
    writeLines(antigravityFile(sources.antigravity, 'conv-twice'), [agInput(0, '2026-07-08T14:00:00Z', 'Describe the rollout order for the satsuma index.'), ...agReply(1, '2026-07-08T14:05:00Z', 'The decision is to ship to one region first.')]);
    const run = () => ADAPTER_NAMES.map(harness => sweep(t.vaultRoot, { harness, source: sources[harness] }));
    assert.deepEqual(run().map(result => result.turns.imported), [1, 2, 1]);
    const snapshot = () => eventFiles(t.vaultRoot).map(rel => {
      const stat = fs.statSync(path.join(t.vaultRoot, rel));
      return [rel, stat.ino, stat.mtimeMs, fs.readFileSync(path.join(t.vaultRoot, rel), 'utf8')];
    });
    const first = snapshot();
    assert.equal(first.length, 4);
    for (const result of run()) {
      assert.equal(result.sessions.swept, 1, 'the log is read again, not skipped');
      assert.equal(result.turns.imported + result.turns.revised, 0);
      assert.deepEqual(Object.keys(result.skipped), ['already_imported']);
    }
    assert.deepEqual(snapshot(), first);
  } finally {
    t.done();
  }
});

test('a hook record of the same session is found across month directories; another session is another turn', () => {
  const t = setup();
  try {
    // The hook files the turn in May. The log dates it in April.
    hookTurn(t.vaultRoot, 'cdx-months', 'turn-a', '2026-05-01T00:00:02Z', ASK, ANSWER);
    // A hook that names the session differently holds the same turn id and the same words.
    hookTurn(t.vaultRoot, 'thread-name', 'turn-b', '2026-05-01T00:00:02Z', ASK, ANSWER);
    writeLines(codexFile(t.source), [
      codexMeta('cdx-months'),
      ...codexPlain('turn-a', '2026-04-30T23:59:59.000Z', ASK, ANSWER),
      ...codexPlain('turn-b', '2026-04-30T23:59:59.500Z', ASK, ANSWER),
    ]);

    const dry = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun: true });
    assert.equal(dry.turns.would_import, 1);
    assert.deepEqual(dry.skipped, { already_captured: 1 });

    const result = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(result.turns.imported, 1);
    assert.deepEqual(result.skipped, { already_captured: 1 });
    const files = eventFiles(t.vaultRoot);
    assert.equal(files.length, 3);
    assert.equal(files.filter(rel => rel.startsWith('sources/events/2026/05/')).length, 2);
    assert.equal(files.filter(rel => rel.startsWith('sources/events/2026/04/')).length, 1);
    assert.equal(sweep(t.vaultRoot, { harness: 'codex', source: t.source }).turns.imported, 0);
    assert.equal(eventFiles(t.vaultRoot).length, 3);
  } finally {
    t.done();
  }
});

test('hook and sweep serialize on one lock: a hook racing the publish cannot take the same file name', () => {
  const t = setup();
  try {
    writeLines(codexFile(t.source), [codexMeta('cdx-race'), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    const link = fs.linkSync;
    let refused = null;
    fs.linkSync = (from, to) => {
      if (refused === null && String(to).replaceAll('\\', '/').includes('/sources/events/')) {
        refused = false;
        // A hook for the same turn of the same session arrives while the sweep publishes.
        try {
          hookTurn(t.vaultRoot, 'cdx-race', 'turn-a', AT, ASK, ANSWER);
        } catch (error) {
          refused = error instanceof VaultError && /capture session state lock timed out/.test(error.message);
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
    const [imported] = records(t.vaultRoot);

    // Once the sweep lets go, the hook files its own record under the next name.
    assert.deepEqual(hookTurn(t.vaultRoot, 'cdx-race', 'turn-a', AT, ASK, ANSWER).map(r => r.state), ['staged', 'committed']);
    const files = eventFiles(t.vaultRoot);
    assert.equal(files.length, 2);
    assert.match(files[1], /-0002\.md$/);
    assert.equal(fs.readFileSync(path.join(t.vaultRoot, imported.rel), 'utf8'), imported.raw);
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

test('a collided publish stays retryable; a record deleted by hand is imported again, an edited one is left alone', () => {
  const t = setup();
  try {
    writeLines(codexFile(t.source), [codexMeta('cdx-lost'), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    const run = () => sweep(t.vaultRoot, { harness: 'codex', source: t.source });

    // Something takes the record name between the existence check and the publish.
    const link = fs.linkSync;
    fs.linkSync = (from, to) => {
      if (String(to).replaceAll('\\', '/').includes('/sources/events/')) fs.writeFileSync(to, 'synthetic occupant', { flag: 'wx' });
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

    assert.equal(run().turns.imported, 1);
    assert.equal(fs.readFileSync(path.join(t.vaultRoot, occupant), 'utf8'), 'synthetic occupant');
    fs.unlinkSync(path.join(t.vaultRoot, occupant));
    assert.deepEqual(run().skipped, { already_imported: 1 });

    // A person edits the record, or empties its body. It is theirs now: left alone, not imported again.
    const [record] = eventFiles(t.vaultRoot);
    const full = path.join(t.vaultRoot, record);
    const raw = fs.readFileSync(full, 'utf8');
    for (const edited of [raw.replace(ANSWER, 'An answer a person rewrote by hand.'), raw.slice(0, raw.indexOf('## User'))]) {
      assert.notEqual(edited, raw);
      fs.writeFileSync(full, edited);
      for (const dryRun of [true, false]) {
        const kept = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun });
        assert.deepEqual(kept.skipped, { already_imported: 1 });
        assert.equal(kept.turns[dryRun ? 'would_import' : 'imported'], 0);
      }
      assert.equal(fs.readFileSync(full, 'utf8'), edited);
      assert.deepEqual(eventFiles(t.vaultRoot), [record]);
    }

    // The record is deleted. The log has not changed, and the turn is imported again.
    fs.unlinkSync(full);
    assert.equal(run().turns.imported, 1);
    assert.equal(records(t.vaultRoot).length, 1);
    assert.ok(records(t.vaultRoot)[0].raw.includes(ANSWER));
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
    // A resumed copy of the same session is the same turns. A fork that carries them under a new
    // session id is another session, and its turns are its own.
    writeLines(codexFile(t.source, 'rollout-fixture-resumed.jsonl'), [codexMeta('cdx-original'), ...turns]);
    writeLines(codexFile(t.source, 'rollout-fixture-fork.jsonl'), [
      codexMeta('cdx-fork'), ...turns,
      ...codexPlain('turn-c', '2026-05-06T08:10:00.000Z', 'Describe the rowan alert policy.', 'The decision is a ten minute rowan alert.'),
    ]);

    const dry = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun: true });
    const real = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(real.turns.imported, 5);
    assert.deepEqual(real.skipped, { already_imported: 2 });
    assert.equal(dry.turns.would_import, real.turns.imported);
    assert.deepEqual(dry.skipped, real.skipped);
    assert.equal(eventFiles(t.vaultRoot).length, 5);
  } finally {
    t.done();
  }
});

// ---------------------------------------------------------------- round 2: one session, one identity

const ASK_B = 'Describe the medlar backoff policy.';
const ANSWER_B = 'The decision is a doubling medlar backoff.';
const AT_B = '2026-05-06T08:05:00.000Z';

test('two sessions that share a turn id and its words are two turns, and both are imported', () => {
  const t = setup();
  try {
    writeLines(codexFile(t.source, 'rollout-fixture-one.jsonl'), [codexMeta('cdx-one'), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    writeLines(codexFile(t.source, 'rollout-fixture-two.jsonl'), [codexMeta('cdx-two'), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    const dry = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun: true });
    assert.equal(dry.turns.would_import, 2);
    const real = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(real.turns.imported, 2);
    assert.deepEqual(real.skipped, {});

    // A hook in a third session is told nothing about either import.
    assert.deepEqual(hookTurn(t.vaultRoot, 'cdx-three', 'turn-a', AT, ASK, ANSWER).map(r => r.state), ['staged', 'committed']);
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 3);
    assert.equal(new Set(recs.map(rec => path.basename(rec.rel).split('-')[1])).size, 3);
    assert.equal(recs.filter(rec => rec.metadata.source_channel === 'import').length, 2);
  } finally {
    t.done();
  }
});

test('identity uses the whole id: ids that share their first 256 characters stay apart', () => {
  const t = setup();
  try {
    const long = 'x'.repeat(256);
    writeLines(geminiFile(t.source, 'session-fixture-one.jsonl', 'project-a'), [
      geminiHeader(`${'s'.repeat(256)}a`),
      ...geminiTurn(`${long}a`, '2026-03-04T10:00:00.000Z', 'Where does the quince cache live?', 'The quince cache lives in the state directory.'),
      ...geminiTurn(`${long}b`, '2026-03-04T10:05:00.000Z', 'How long is the damson window?', 'The damson window is thirty days.'),
    ]);
    writeLines(geminiFile(t.source, 'session-fixture-two.jsonl', 'project-b'), [
      geminiHeader(`${'s'.repeat(256)}b`),
      ...geminiTurn(`${long}a`, '2026-03-04T10:00:00.000Z', 'Where does the quince cache live?', 'The quince cache lives in the state directory.'),
    ]);
    const dry = sweep(t.vaultRoot, { harness: 'gemini', source: t.source, dryRun: true });
    assert.equal(dry.turns.would_import, 3);
    const real = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(real.turns.imported, 3);
    assert.deepEqual(real.skipped, {});
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 3);
    assert.equal(new Set(recs.map(rec => path.basename(rec.rel).split('-')[1])).size, 2);
    assert.equal(recs.filter(rec => /damson window is thirty days/.test(rec.raw)).length, 1);
    assert.deepEqual(sweep(t.vaultRoot, { harness: 'gemini', source: t.source }).skipped, { already_imported: 3 });
  } finally {
    t.done();
  }
});

test('no shared claim store exists, and many sessions sharing one turn id each keep their own import', () => {
  const t = setup();
  try {
    const sessions = Array.from({ length: 17 }, (_, n) => `cdx-many-${n}`);
    sessions.forEach((session, n) => {
      writeLines(codexFile(t.source, `rollout-fixture-${String(n).padStart(2, '0')}.jsonl`), [codexMeta(session), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    });
    const real = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(real.turns.imported, 17);
    assert.equal(fs.existsSync(path.join(t.vaultRoot, '.00system', 'sweep-state', 'turns')), false);
    // The sweep keeps one lock file per harness and nothing else: no cursor, no claims.
    assert.deepEqual(fs.readdirSync(path.join(t.vaultRoot, '.00system', 'sweep-state')), ['codex.lock']);
    // The first session's import is as findable as the last one's.
    assert.deepEqual(sweep(t.vaultRoot, { harness: 'codex', source: t.source }).skipped, { already_imported: 17 });
    assert.equal(records(t.vaultRoot).length, 17);
  } finally {
    t.done();
  }
});

test('a Stop with no turn id never selects the import the sweep wrote for a later turn', () => {
  const t = setup();
  try {
    assert.deepEqual(hookTurn(t.vaultRoot, 'cdx-f', 'turn-a', AT, ASK, ANSWER).map(r => r.state), ['staged', 'committed']);
    const first = records(t.vaultRoot)[0];
    writeLines(codexFile(t.source), [
      codexMeta('cdx-f'),
      ...codexPlain('turn-a', AT, ASK, ANSWER),
      ...codexPlain('turn-b', AT_B, ASK_B, ANSWER_B),
    ]);
    const real = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(real.turns.imported, 1);
    assert.deepEqual(real.skipped, { already_captured: 1 });
    const imported = records(t.vaultRoot).find(rec => rec.metadata.source_channel === 'import');

    // The Stop of the second turn arrives late and names no turn.
    const late = hookFor(t.vaultRoot)({ hook_event_name: 'Stop', session_id: 'cdx-f', last_assistant_message: ANSWER_B });
    // What the hook does with its own records is the hook's business, unchanged from before the
    // sweep existed. It does not pick the import.
    assert.notEqual(late.path, imported.rel);
    assert.equal(first.metadata.source_channel, 'hook_turn');
    const recs = records(t.vaultRoot);
    assert.equal(recs.find(rec => rec.rel === imported.rel).raw, imported.raw);
    assert.equal(recs.filter(rec => rec.metadata.source_channel === 'import').length, 1);
  } finally {
    t.done();
  }
});

test('a reply that changed under an imported turn id is written as a revision, never as a rewrite', () => {
  const t = setup();
  try {
    const file = geminiFile(t.source);
    writeLines(file, [geminiHeader('gem-revise'), ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Where does the quince cache live?', 'The quince cache lives in the state directory.')]);
    assert.equal(sweep(t.vaultRoot, { harness: 'gemini', source: t.source }).turns.imported, 1);
    const first = records(t.vaultRoot)[0];

    // The same message id written again replaces the earlier answer.
    appendLines(file, [{ id: 'g1b', timestamp: '2026-03-04T10:00:00.000Z', type: 'gemini', content: 'Correction: the quince cache lives in the cache directory.' }]);
    const dry = sweep(t.vaultRoot, { harness: 'gemini', source: t.source, dryRun: true });
    assert.equal(dry.turns.would_revise, 1);
    assert.equal(dry.turns.would_import, 0);
    assert.equal(records(t.vaultRoot).length, 1);
    const real = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(real.turns.revised, 1);
    assert.equal(real.turns.imported, 0);
    assert.deepEqual(real.skipped, {});

    let recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    assert.equal(recs.find(rec => rec.rel === first.rel).raw, first.raw);
    const revision = recs.find(rec => rec.rel !== first.rel);
    assert.ok(revision.metadata.sources.includes(`revision-of:${first.metadata.id}`));
    assert.equal(first.metadata.sources.some(source => source.startsWith('revision-of:')), false);
    assert.match(revision.raw, /Correction: the quince cache lives in the cache directory\./);
    assert.equal(revision.metadata.source_channel, 'import');

    // Nothing more is owed.
    const again = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(again.turns.imported + again.turns.revised, 0);
    assert.deepEqual(again.skipped, { already_imported: 1 });
    recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    const health = checkVault(t.vaultRoot, false);
    assert.equal(health.state, 'ready');
    assert.equal(health.quarantine.length, 0);
  } finally {
    t.done();
  }
});

test('a revision is told from its import by the whole reply, past the point where records are cut', () => {
  const t = setup();
  try {
    const file = geminiFile(t.source);
    const long = `The decision is to keep the quince cache. ${'quince '.repeat(10_000)}`;
    assert.ok(long.length > 60_000);
    const turn = ending => [geminiHeader('gem-long'), ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Where does the quince cache live?', `${long}ending one way.${ending}`)];
    writeLines(file, turn(''));
    assert.equal(sweep(t.vaultRoot, { harness: 'gemini', source: t.source }).turns.imported, 1);
    const first = records(t.vaultRoot)[0];
    assert.match(first.raw, /\[truncated\]/);
    assert.doesNotMatch(first.raw, /ending one way/);

    // The reply changes only after the cut: the two records hold the same clipped text.
    writeLines(file, turn(' Then it changed.'));
    const dry = sweep(t.vaultRoot, { harness: 'gemini', source: t.source, dryRun: true });
    assert.equal(dry.turns.would_revise, 1);
    const real = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(real.turns.revised, 1);
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    assert.equal(recs.find(rec => rec.rel === first.rel).raw, first.raw);
    const revision = recs.find(rec => rec.rel !== first.rel);
    assert.ok(revision.metadata.sources.includes(`revision-of:${first.metadata.id}`));
    const tag = rec => rec.metadata.sources.find(source => source.startsWith('reply:'));
    assert.match(tag(first), /^reply:[a-f0-9]{32}$/);
    assert.notEqual(tag(revision), tag(first));

    const again = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(again.turns.imported + again.turns.revised, 0);
    assert.deepEqual(again.skipped, { already_imported: 1 });
    assert.equal(records(t.vaultRoot).length, 2);
  } finally {
    t.done();
  }
});


test('a Codex turn the log has rolled back is not imported; one imported before the rollback stays', () => {
  const t = setup();
  try {
    const rollback = n => ({ timestamp: '2026-05-06T08:07:00.000Z', type: 'event_msg', payload: { type: 'thread_rolled_back', num_turns: n } });
    const file = codexFile(t.source);
    writeLines(file, [
      codexMeta('cdx-rollback'),
      ...codexPlain('turn-a', AT, ASK, ANSWER),
      ...codexPlain('turn-b', AT_B, ASK_B, ANSWER_B),
      rollback(1),
      ...codexPlain('turn-c', '2026-05-06T08:10:00.000Z', 'Describe the rowan alert policy.', 'The decision is a ten minute rowan alert.'),
    ]);
    const dry = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun: true });
    assert.equal(dry.turns.would_import, 2);
    assert.deepEqual(dry.skipped, { rolled_back: 1 });
    const real = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(real.turns.imported, 2);
    assert.deepEqual(real.skipped, { rolled_back: 1 });
    let recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    assert.equal(recs.some(rec => rec.raw.includes(ANSWER_B)), false);

    // A rollback that lands after the import takes nothing back: the vault records what happened.
    appendLines(file, [rollback(1)]);
    const later = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(later.turns.imported, 0);
    assert.deepEqual(later.skipped, { rolled_back: 2, already_imported: 1 });
    const kept = records(t.vaultRoot);
    assert.equal(kept.length, 2);
    for (const rec of recs) assert.equal(kept.find(k => k.rel === rec.rel).raw, rec.raw);

    // A count that is not a positive whole number takes back the one turn a rollback always does.
    const odd = setup();
    try {
      writeLines(codexFile(odd.source), [
        codexMeta('cdx-rollback-odd'),
        ...codexPlain('turn-a', AT, ASK, ANSWER),
        ...codexPlain('turn-b', AT_B, ASK_B, ANSWER_B),
        { timestamp: AT_B, type: 'event_msg', payload: { type: 'thread_rolled_back', num_turns: 'many' } },
      ]);
      const result = sweep(odd.vaultRoot, { harness: 'codex', source: odd.source });
      assert.equal(result.turns.imported, 1);
      assert.deepEqual(result.skipped, { rolled_back: 1 });
    } finally {
      odd.done();
    }
  } finally {
    t.done();
  }
});

test('Antigravity conversations a T3 thread delegated are screened out, and an unmapped one is marked unknown', () => {
  const t = setup();
  try {
    const data = path.join(t.base, 'userdata');
    const source = path.join(data, 'providers', 'antigravity');
    const conversation = (name, prompt) => writeLines(antigravityFile(source, name), [
      agInput(0, '2026-07-08T14:00:00Z', prompt),
      ...agReply(1, '2026-07-08T14:05:00Z', 'The decision is to ship to one region first.'),
    ]);
    for (const name of ['conv-person', 'conv-parent', 'conv-spawned', 'conv-delegated', 'conv-unknown']) {
      conversation(name, `Describe the rollout order for ${name}.`);
    }
    const parentDir = path.dirname(path.dirname(path.dirname(antigravityFile(source, 'conv-parent'))));
    fs.mkdirSync(path.join(parentDir, '.system_generated', 'subagents'), { recursive: true });
    fs.writeFileSync(path.join(parentDir, '.system_generated', 'subagents', 'child.json'), JSON.stringify({ conversationId: 'conv-spawned' }));

    const { DatabaseSync } = require('node:sqlite');
    const state = path.join(data, 'statev2.sqlite');
    const db = new DatabaseSync(state);
    db.exec('CREATE TABLE orchestration_v2_projection_subagents (child_thread_id TEXT)');
    db.exec('CREATE TABLE orchestration_v2_projection_provider_threads (provider TEXT, thread_id TEXT, payload_json TEXT)');
    const thread = db.prepare('INSERT INTO orchestration_v2_projection_provider_threads VALUES (?, ?, ?)');
    const native = id => JSON.stringify({ nativeThreadRef: { nativeId: id } });
    thread.run('antigravity', 'thread-person', native('conv-person'));
    thread.run('antigravity', 'thread-parent', native('conv-parent'));
    thread.run('antigravity', 'thread-child', native('conv-delegated'));
    // Another provider's thread with the same native id says nothing about this conversation.
    thread.run('codex', 'thread-child', native('conv-unknown'));
    db.prepare('INSERT INTO orchestration_v2_projection_subagents VALUES (?)').run('thread-child');
    db.close();
    const stateBefore = fs.readFileSync(state);

    const dry = sweep(t.vaultRoot, { harness: 'antigravity', source, dryRun: true });
    assert.deepEqual(dry.origins, { person: 2, delegated: 1, spawned: 1, unknown: 1 });
    assert.equal(dry.turns.would_import, 3);
    const real = sweep(t.vaultRoot, { harness: 'antigravity', source });
    assert.deepEqual(real.origins, { person: 2, delegated: 1, spawned: 1, unknown: 1 });
    assert.equal(real.sessions.subagent, 2);
    assert.equal(real.turns.imported, 3);
    assert.deepEqual(fs.readFileSync(state), stateBefore, 'the state database is only ever read');

    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 3);
    assert.equal(recs.some(rec => /conv-(spawned|delegated)\./.test(rec.raw)), false);
    const bySession = new Map(recs.map(rec => [rec.metadata.session_id, rec]));
    assert.ok(bySession.get('conv-person').metadata.sources.includes('t3-thread-id:thread-person'));
    assert.ok(bySession.get('conv-parent').metadata.sources.includes('t3-thread-id:thread-parent'));
    assert.equal(bySession.get('conv-unknown').metadata.sources.some(s => s.startsWith('t3-thread-id:')), false);
    const marked = recs.filter(rec => rec.metadata.sources.includes('origin:unknown'));
    assert.equal(marked.length, 1);
    assert.match(marked[0].raw, /rollout order for conv-unknown\./);

    // With no readable state database nothing is known, and nothing is guessed to be a person.
    fs.rmSync(state);
    const blind = sweep(t.vaultRoot, { harness: 'antigravity', source, dryRun: true });
    assert.deepEqual(blind.origins, { spawned: 1, unknown: 4 });
  } finally {
    t.done();
  }
});

// ---------------------------------------------------------------- round 2: findings

test('Gemini text an error follows, or that carries an inline function call, is not a final reply', () => {
  const t = setup();
  try {
    const at = n => `2026-03-04T10:0${n}:00.000Z`;
    writeLines(geminiFile(t.source), [
      geminiHeader('gem-narration'),
      { id: 'u1', timestamp: at(1), type: 'user', content: [{ text: 'Where does the quince cache live?' }] },
      { id: 'g1', timestamp: at(1), type: 'gemini', content: 'FIXTURE-INTERIM-NARRATION before the request failed.' },
      { id: 'e1', timestamp: at(1), type: 'error', content: 'The request failed.' },
      { id: 'u2', timestamp: at(2), type: 'user', content: [{ text: 'How long is the damson window?' }] },
      { id: 'g2', timestamp: at(2), type: 'gemini', content: [{ text: 'FIXTURE-INTERIM-NARRATION while calling a tool.' }, { functionCall: { name: 'run_shell', args: { command: 'FIXTURE-TOOL-ARGS' } } }] },
      ...geminiTurn(3, at(3), 'Describe the sloe retention policy.', 'The decision is to keep sloe records for thirty days.'),
    ]);
    const dry = sweep(t.vaultRoot, { harness: 'gemini', source: t.source, dryRun: true });
    assert.equal(dry.turns.would_import, 1);
    assert.deepEqual(dry.skipped, { no_final_reply: 2 });
    const real = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(real.turns.imported, 1);
    assert.deepEqual(real.skipped, { no_final_reply: 2 });
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.doesNotMatch(recs[0].raw, NEVER_WRITTEN);
  } finally {
    t.done();
  }
});

test('a row dropped by the line cap leaves its turn undecided instead of hiding work from it', () => {
  const t = setup();
  try {
    const file = geminiFile(t.source);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const line = obj => JSON.stringify(obj) + '\n';
    fs.writeFileSync(file, [
      line(geminiHeader('gem-capped')),
      line({ id: 'u1', timestamp: '2026-03-04T10:00:00.000Z', type: 'user', content: [{ text: 'Where does the quince cache live?' }] }),
      line({ id: 'g1', timestamp: '2026-03-04T10:00:00.000Z', type: 'gemini', content: 'The quince cache lives in the state directory.' }),
      // A tool call too long to read. Dropped, it must not make the text above look final.
      line({ id: 'g1x', timestamp: '2026-03-04T10:00:01.000Z', type: 'gemini', content: '', toolCalls: [{ name: 'run_shell', args: { command: 'x'.repeat(16 * 1024 * 1024 + 16) } }] }),
      ...geminiTurn(2, '2026-03-04T10:05:00.000Z', 'How long is the damson window?', 'The damson window is thirty days.').map(line),
    ].join(''));
    for (const dryRun of [true, false]) {
      const result = sweep(t.vaultRoot, { harness: 'gemini', source: t.source, dryRun });
      assert.equal(result.lines.oversized, 1);
      assert.equal(result.turns[dryRun ? 'would_import' : 'imported'], 1);
      assert.deepEqual(result.skipped, { unreadable_row: 1 });
    }
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.match(recs[0].raw, /damson window is thirty days/);
  } finally {
    t.done();
  }
});

test('the privacy screen reads the joined prompt, the session id, and nested injected blocks', () => {
  const t = setup();
  try {
    // A label in one typed event and its value in the next: neither part alone looks like a secret.
    writeLines(codexFile(t.source, 'rollout-fixture-split.jsonl'), [
      codexMeta('cdx-split'),
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_started', turn_id: 'turn-a' } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'user_message', message: 'Use this for the greengage deploy job. password:' } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'user_message', message: 'fixture-not-real-12345 and then retry twice.' } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_complete', turn_id: 'turn-a', last_agent_message: ANSWER } },
    ]);
    // A session id is written into every record, so it is screened like any other value.
    writeLines(codexFile(t.source, 'rollout-fixture-session.jsonl'), [codexMeta('password=fixture-not-real-1'), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    for (const dryRun of [true, false]) {
      const result = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun });
      assert.equal(result.turns[dryRun ? 'would_import' : 'imported'], 0);
      assert.deepEqual(result.skipped, { possible_credential: 2 });
    }
    assert.equal(eventFiles(t.vaultRoot).length, 0);

    // A block nested in another of its kind goes with it, however deep.
    const nested = '<hook_context>outer <hook_context>FIXTURE-ENVIRONMENT <hook_context>FIXTURE-METADATA</hook_context></hook_context> FIXTURE-SYSTEM-BODY</hook_context>';
    writeLines(geminiFile(t.source), [
      geminiHeader('gem-nested'),
      { id: 'u1', timestamp: '2026-03-04T10:00:00.000Z', type: 'user', content: [{ text: `${nested}\n${ASK}` }] },
      { id: 'g1', timestamp: '2026-03-04T10:00:00.000Z', type: 'gemini', content: ANSWER },
      { id: 'u2', timestamp: '2026-03-04T10:05:00.000Z', type: 'user', content: [{ text: nested }] },
      { id: 'g2', timestamp: '2026-03-04T10:05:00.000Z', type: 'gemini', content: ANSWER_B },
    ]);
    const result = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(result.turns.imported, 1);
    assert.deepEqual(result.skipped, { injected_preamble: 1 });
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.ok(recs[0].raw.includes(`## User\n\n${ASK}\n\n## Assistant (builder)\n\n${ANSWER}`));
    assert.doesNotMatch(recs[0].raw, NEVER_WRITTEN);
    assert.doesNotMatch(recs[0].raw, /hook_context|outer/);
  } finally {
    t.done();
  }
});

test('a file that no longer decodes stands for no turn: it is left as it is and the turn is imported beside it', () => {
  const t = setup();
  try {
    writeLines(codexFile(t.source), [codexMeta('cdx-cursor'), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    assert.equal(sweep(t.vaultRoot, { harness: 'codex', source: t.source }).turns.imported, 1);
    const [first] = eventFiles(t.vaultRoot);

    // Something that is not a record now sits at that path. A file being there proves nothing.
    fs.writeFileSync(path.join(t.vaultRoot, first), 'Unrelated text that is not a record of any turn.\n');
    const dry = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun: true });
    assert.equal(dry.turns.would_import, 1);
    const real = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(real.turns.imported, 1);
    const files = eventFiles(t.vaultRoot);
    assert.equal(files.length, 2);
    assert.ok(fs.readFileSync(path.join(t.vaultRoot, files.find(rel => rel !== first)), 'utf8').includes(ANSWER));
    assert.equal(fs.readFileSync(path.join(t.vaultRoot, first), 'utf8'), 'Unrelated text that is not a record of any turn.\n');
    assert.equal(sweep(t.vaultRoot, { harness: 'codex', source: t.source }).turns.imported, 0);
    assert.equal(eventFiles(t.vaultRoot).length, 2);
  } finally {
    t.done();
  }
});

test('a dry run rejects a record that is too large, with the reason a real run gives', () => {
  const t = setup();
  try {
    // Within the character limit, and over the byte limit once written.
    const wide = '€'.repeat(59_000);
    writeLines(codexFile(t.source), [
      codexMeta('cdx-wide'),
      ...codexPlain('turn-a', AT, `Describe the greengage price list. ${wide}`, `The decision is this greengage price list. ${wide}`),
      ...codexPlain('turn-b', AT_B, ASK_B, ANSWER_B),
    ]);
    const dry = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun: true });
    const real = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(real.turns.imported, 1);
    assert.deepEqual(real.skipped, { too_large: 1 });
    assert.equal(dry.turns.would_import, real.turns.imported);
    assert.deepEqual(dry.skipped, real.skipped);
    assert.equal(eventFiles(t.vaultRoot).length, 1);
  } finally {
    t.done();
  }
});

test('Codex takes the typed prompt over an injected one, and only the answer the completion closes', () => {
  const t = setup();
  try {
    const item = (turnId, payload) => ({ timestamp: AT, type: 'response_item', payload: { ...payload, internal_chat_message_metadata_passthrough: { turn_id: turnId, content_item_kinds: payload.kinds || null } } });
    writeLines(codexFile(t.source), [
      codexMeta('cdx-select'),
      // The event holds only injected text. The labelled item holds what was typed.
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_started', turn_id: 'turn-a' } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'user_message', message: '<environment_context>FIXTURE-ENVIRONMENT</environment_context>' } },
      item('turn-a', { type: 'message', role: 'user', content: [{ type: 'input_text', text: ASK }], kinds: ['user.text'] }),
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_complete', turn_id: 'turn-a', last_agent_message: ANSWER } },
      // A final answer, then more tool work, then a completion that says nothing.
      { timestamp: AT_B, type: 'event_msg', payload: { type: 'task_started', turn_id: 'turn-b' } },
      { timestamp: AT_B, type: 'event_msg', payload: { type: 'user_message', message: ASK_B } },
      item('turn-b', { type: 'message', role: 'assistant', phase: 'final_answer', content: [{ type: 'output_text', text: ANSWER_B }] }),
      { timestamp: AT_B, type: 'response_item', payload: { type: 'function_call', name: 'shell', arguments: 'FIXTURE-TOOL-ARGS' } },
      { timestamp: AT_B, type: 'response_item', payload: { type: 'function_call_output', output: 'FIXTURE-TOOL-RESULT' } },
      { timestamp: AT_B, type: 'event_msg', payload: { type: 'task_complete', turn_id: 'turn-b' } },
      // Bookkeeping between a final answer and its completion leaves the answer standing.
      { timestamp: '2026-05-06T08:10:00.000Z', type: 'event_msg', payload: { type: 'task_started', turn_id: 'turn-c' } },
      { timestamp: '2026-05-06T08:10:00.000Z', type: 'event_msg', payload: { type: 'user_message', message: 'Describe the rowan alert policy.' } },
      item('turn-c', { type: 'message', role: 'assistant', phase: 'final_answer', content: [{ type: 'output_text', text: 'The decision is a ten minute rowan alert.' }] }),
      { timestamp: '2026-05-06T08:10:00.000Z', type: 'event_msg', payload: { type: 'token_count' } },
      { timestamp: '2026-05-06T08:10:00.000Z', type: 'event_msg', payload: { type: 'task_complete', turn_id: 'turn-c' } },
    ]);
    const dry = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun: true });
    assert.equal(dry.turns.would_import, 2);
    const real = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(real.turns.imported, 2);
    assert.deepEqual(real.skipped, { no_final_reply: 1 });
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    assert.ok(recs[0].raw.includes(`## User\n\n${ASK}\n\n## Assistant (builder)\n\n${ANSWER}`));
    assert.match(recs[1].raw, /ten minute rowan alert/);
    for (const rec of recs) {
      assert.doesNotMatch(rec.raw, NEVER_WRITTEN);
      assert.equal(rec.raw.includes(ANSWER_B), false);
    }
  } finally {
    t.done();
  }
});

test('an Antigravity answer stands when only a bookkeeping row follows it, and falls when work does', () => {
  const t = setup();
  try {
    const generic = (step, at, extra) => ({ step_index: step, source: 'MODEL', type: 'GENERIC', status: 'DONE', created_at: at, content: 'FIXTURE-TOOL-RESULT', ...extra });
    writeLines(antigravityFile(t.source, 'conv-bookkeeping'), [
      agInput(0, '2026-07-08T14:00:00Z', 'Describe the rollout order for the plum service.'),
      ...agWork(1, '2026-07-08T14:01:00Z'),
      ...agReply(5, '2026-07-08T14:05:00Z', 'The decision is to ship to one region first.'),
      generic(7, '2026-07-08T14:05:01Z'),
      agInput(8, '2026-07-08T14:10:00Z', 'Describe the rollback order for the plum service.'),
      ...agReply(9, '2026-07-08T14:15:00Z', 'FIXTURE-INTERIM-NARRATION that more work followed.'),
      generic(11, '2026-07-08T14:15:01Z', { tool_calls: [{ name: 'run_command', args: { CommandLine: 'FIXTURE-TOOL-ARGS' } }] }),
      agInput(12, '2026-07-08T14:20:00Z', 'Describe the canary order for the plum service.'),
      ...agReply(13, '2026-07-08T14:25:00Z', 'FIXTURE-INTERIM-NARRATION that an error followed.'),
      generic(15, '2026-07-08T14:25:01Z', { status: 'ERROR' }),
    ]);
    const dry = sweep(t.vaultRoot, { harness: 'antigravity', source: t.source, dryRun: true });
    assert.equal(dry.turns.would_import, 1);
    const real = sweep(t.vaultRoot, { harness: 'antigravity', source: t.source });
    assert.equal(real.turns.imported, 1);
    assert.deepEqual(real.skipped, { no_final_reply: 2 });
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.match(recs[0].raw, /ship to one region first/);
    assert.doesNotMatch(recs[0].raw, NEVER_WRITTEN);
  } finally {
    t.done();
  }
});

// ---------------------------------------------------------------- round 3: findings

test('Gemini narration is not a final reply once a model row holding only a tool result follows it', () => {
  const t = setup();
  try {
    const at = '2026-03-04T10:00:00.000Z';
    const rows = tail => [
      geminiHeader('gem-result-only'),
      { id: 'u1', timestamp: at, type: 'user', content: [{ text: 'Where does the quince cache live?' }] },
      { id: 'g1', timestamp: at, type: 'gemini', content: NARRATION },
      // A model row with a tool result and nothing else: the turn was still working.
      { id: 'g2', timestamp: at, type: 'gemini', content: [{ functionResponse: { name: 'run_shell', response: { output: 'FIXTURE-TOOL-RESULT' } } }] },
      ...tail,
    ];
    writeLines(geminiFile(t.source), rows([]));
    for (const dryRun of [true, false]) {
      const result = sweep(t.vaultRoot, { harness: 'gemini', source: t.source, dryRun });
      assert.equal(result.turns[dryRun ? 'would_import' : 'imported'], 0);
      assert.deepEqual(result.skipped, { no_final_reply: 1 });
    }
    assert.equal(eventFiles(t.vaultRoot).length, 0);

    // Text after the tool work is a final reply, and the narration is not kept with it.
    writeLines(geminiFile(t.source), rows([{ id: 'g3', timestamp: at, type: 'gemini', content: 'The quince cache lives in the state directory.' }]));
    assert.equal(sweep(t.vaultRoot, { harness: 'gemini', source: t.source }).turns.imported, 1);
    const [record] = records(t.vaultRoot);
    assert.match(record.raw, /quince cache lives in the state directory/);
    assert.equal(record.raw.includes(NARRATION), false);
    assert.doesNotMatch(record.raw, /FIXTURE-TOOL-RESULT/);
  } finally {
    t.done();
  }
});

test('a Codex final_answer that tool work follows is not final, even when task_complete repeats it', () => {
  const t = setup();
  try {
    const said = (turnId, phase, text) => ({
      timestamp: AT, type: 'response_item',
      payload: { type: 'message', role: 'assistant', phase, content: [{ type: 'output_text', text }], internal_chat_message_metadata_passthrough: { content_item_kinds: null, turn_id: turnId } },
    });
    const turn = (turnId, tail) => [
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_started', turn_id: turnId } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'user_message', message: `${ASK} (${turnId})` } },
      said(turnId, 'final_answer', ANSWER),
      { timestamp: AT, type: 'response_item', payload: { type: 'function_call', name: 'shell', arguments: 'FIXTURE-TOOL-ARGS' } },
      { timestamp: AT, type: 'response_item', payload: { type: 'function_call_output', output: 'FIXTURE-TOOL-RESULT' } },
      ...tail,
    ];
    const LATER = 'After the last command, the final decision is to retry once.';
    writeLines(codexFile(t.source), [
      codexMeta('cdx-not-final'),
      // The completion event repeats text the turn kept working after.
      ...turn('turn-a', [{ timestamp: AT, type: 'event_msg', payload: { type: 'task_complete', turn_id: 'turn-a', last_agent_message: ANSWER } }]),
      // The same, and then the turn says its last word.
      ...turn('turn-b', [said('turn-b', 'final_answer', LATER), { timestamp: AT, type: 'event_msg', payload: { type: 'task_complete', turn_id: 'turn-b', last_agent_message: LATER } }]),
    ]);
    for (const dryRun of [true, false]) {
      const result = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun });
      assert.equal(result.turns[dryRun ? 'would_import' : 'imported'], 1);
      assert.deepEqual(result.skipped, { no_final_reply: 1 });
    }
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.ok(recs[0].raw.includes(LATER));
    assert.equal(recs[0].raw.includes(ANSWER), false);
  } finally {
    t.done();
  }
});

test('an injected block that never closes takes everything after its opener with it', () => {
  const t = setup();
  try {
    assert.equal(stripInjected('Summarize the fig pipeline stages.\n<hook_context>FIXTURE-ENVIRONMENT'), 'Summarize the fig pipeline stages.');
    assert.equal(stripInjected('<hook_context>FIXTURE-ENVIRONMENT\nSummarize the fig pipeline stages.'), '');
    assert.equal(stripInjected('Typed. <hook_context>a</hook_context> More. <environment_context>FIXTURE-ENVIRONMENT'), 'Typed.   More.');

    const reply = 'Ingest, dry, press and ship.';
    writeLines(geminiFile(t.source), [
      geminiHeader('gem-unclosed'),
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Summarize the fig pipeline stages.\n<hook_context>FIXTURE-ENVIRONMENT with no closer', reply),
      ...geminiTurn(2, '2026-03-04T10:05:00.000Z', '<hook_context>FIXTURE-METADATA\nHow long is the damson window?', 'The damson window is thirty days.'),
    ]);
    writeLines(codexFile(t.source), [codexMeta('cdx-unclosed'), ...codexPlain('turn-a', AT, `${ASK}\n<hook_context>FIXTURE-ENVIRONMENT`, ANSWER)]);
    writeLines(antigravityFile(t.source, 'conv-unclosed'), [
      agInput(0, '2026-07-08T14:00:00Z', 'Describe the rollout order for the satsuma index.\n<hook_context>FIXTURE-ENVIRONMENT'),
      ...agReply(1, '2026-07-08T14:05:00Z', 'The decision is to ship to one region first.'),
    ]);
    const gemini = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(gemini.turns.imported, 1);
    assert.deepEqual(gemini.skipped, { injected_preamble: 1 });
    assert.equal(sweep(t.vaultRoot, { harness: 'codex', source: t.source }).turns.imported, 1);
    assert.equal(sweep(t.vaultRoot, { harness: 'antigravity', source: t.source }).turns.imported, 1);
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 3);
    for (const rec of recs) assert.doesNotMatch(rec.raw, /hook_context|USER_REQUEST|FIXTURE-ENVIRONMENT|FIXTURE-METADATA|no closer|damson/);
    assert.equal(recs.filter(rec => rec.raw.includes('Summarize the fig pipeline stages.')).length, 1);
  } finally {
    t.done();
  }
});

test('the credential screen reads decoded values: escaped whitespace after a scheme word does not hide one', () => {
  const t = setup();
  try {
    // Not real credentials. A tab is written as an escape in a record's frontmatter.
    const tabbed = 'authorization: bearer\tfixture-not-real-1';
    writeLines(geminiFile(t.source), [geminiHeader(tabbed), ...geminiTurn(1, '2026-03-04T10:00:00.000Z', 'Where does the quince cache live?', 'The quince cache lives in the state directory.')]);
    writeLines(codexFile(t.source), [codexMeta(tabbed), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    writeLines(codexFile(t.source, 'rollout-fixture-two.jsonl'), [codexMeta('cdx-tabbed-title'), ...codexPlain('turn-a', AT, `authorization: basic\u000bfixture-not-real-2 ${ASK}`, ANSWER)]);
    for (const [harness, count] of [['gemini', 1], ['codex', 2]]) {
      for (const dryRun of [true, false]) {
        const result = sweep(t.vaultRoot, { harness, source: t.source, dryRun });
        assert.equal(result.turns[dryRun ? 'would_import' : 'imported'], 0);
        assert.deepEqual(result.skipped, { possible_credential: count });
      }
    }
    assert.equal(eventFiles(t.vaultRoot).length, 0);
  } finally {
    t.done();
  }
});

test('the credential screen reads the whole joined prompt before it is cut: a label split across two parts is caught', () => {
  const t = setup();
  try {
    // Not a real credential. The label ends one prompt event, past the cut, and its value starts the next.
    const first = `${'quince '.repeat(9_000)}and the password:`;
    assert.ok(first.length > 60_000);
    const split = (session, second) => [
      codexMeta(session),
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_started', turn_id: 'turn-a' } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'user_message', message: first } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'user_message', message: second } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_complete', turn_id: 'turn-a', last_agent_message: ANSWER } },
    ];
    writeLines(codexFile(t.source), split('cdx-split', 'fixture-not-real-12345 is what the note said.'));
    for (const dryRun of [true, false]) {
      const result = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun });
      assert.equal(result.turns[dryRun ? 'would_import' : 'imported'], 0);
      assert.deepEqual(result.skipped, { possible_credential: 1 });
    }
    assert.equal(eventFiles(t.vaultRoot).length, 0);

    // The same two parts with nothing after the label are an ordinary long prompt.
    writeLines(codexFile(t.source), split('cdx-split', 'is kept elsewhere.'));
    assert.equal(sweep(t.vaultRoot, { harness: 'codex', source: t.source }).turns.imported, 1);
    assert.match(records(t.vaultRoot)[0].raw, /\[truncated\]/);
  } finally {
    t.done();
  }
});

test('Antigravity logs in the T3 layout are never a person when the state database cannot answer', () => {
  const t = setup();
  try {
    const { DatabaseSync } = require('node:sqlite');
    // A data directory with a name of its own: the layout decides, not the name.
    const data = path.join(t.base, 'custom-data-dir');
    const source = path.join(data, 'providers', 'antigravity');
    const state = path.join(data, 'statev2.sqlite');
    for (const name of ['conv-one', 'conv-two', 'conv-kid']) {
      writeLines(antigravityFile(source, name), [
        agInput(0, '2026-07-08T14:00:00Z', `Describe the rollout order for ${name}.`),
        ...agReply(1, '2026-07-08T14:05:00Z', 'The decision is to ship to one region first.'),
      ]);
    }
    const parentDir = path.dirname(path.dirname(path.dirname(antigravityFile(source, 'conv-one'))));
    fs.mkdirSync(path.join(parentDir, '.system_generated', 'subagents'), { recursive: true });
    fs.writeFileSync(path.join(parentDir, '.system_generated', 'subagents', 'child.json'), JSON.stringify({ conversationId: 'conv-kid' }));
    const origins = () => sweep(t.vaultRoot, { harness: 'antigravity', source, dryRun: true }).origins;
    const BLIND = { spawned: 1, unknown: 2 };
    const sidecars = () => fs.readdirSync(data).filter(name => name.startsWith('statev2.sqlite')).sort();
    const build = (file, journal) => {
      const db = new DatabaseSync(file);
      db.exec(`PRAGMA journal_mode=${journal}`);
      db.exec('CREATE TABLE orchestration_v2_projection_subagents (child_thread_id TEXT)');
      db.exec('CREATE TABLE orchestration_v2_projection_provider_threads (provider TEXT, thread_id TEXT, payload_json TEXT)');
      const thread = db.prepare('INSERT INTO orchestration_v2_projection_provider_threads VALUES (?, ?, ?)');
      thread.run('antigravity', 'thread-one', JSON.stringify({ nativeThreadRef: { nativeId: 'conv-one' } }));
      thread.run('antigravity', 'thread-two', JSON.stringify({ nativeThreadRef: { nativeId: 'conv-two' } }));
      db.prepare('INSERT INTO orchestration_v2_projection_subagents VALUES (?)').run('thread-two');
      return db;
    };

    // Missing.
    assert.deepEqual(origins(), BLIND);
    // Corrupt.
    fs.writeFileSync(state, 'this is not a database file at all, only some synthetic text.\n'.repeat(80));
    assert.deepEqual(origins(), BLIND);
    assert.deepEqual(sidecars(), ['statev2.sqlite']);
    fs.unlinkSync(state);
    // Another shape: the tables are there under other names.
    let db = new DatabaseSync(state);
    db.exec('CREATE TABLE provider_threads_next (provider TEXT, thread_id TEXT, payload_json TEXT)');
    db.close();
    assert.deepEqual(origins(), BLIND);
    fs.unlinkSync(state);

    // Readable and closed cleanly, in write-ahead mode: the answer is known, the database bytes
    // stay as they were, and a dry run leaves no sidecar file beside it.
    build(state, 'WAL').close();
    assert.deepEqual(sidecars(), ['statev2.sqlite']);
    const bytes = fs.readFileSync(state);
    const calls = [];
    const prepare = DatabaseSync.prototype.prepare;
    DatabaseSync.prototype.prepare = function (sql) {
      calls.push(sql);
      return prepare.call(this, sql);
    };
    try {
      assert.deepEqual(origins(), { person: 1, delegated: 1, spawned: 1 });
    } finally {
      DatabaseSync.prototype.prepare = prepare;
    }
    assert.equal(calls.length, 2, 'two reads in a run, and each is one statement, one snapshot');
    assert.deepEqual(sidecars(), ['statev2.sqlite']);
    assert.deepEqual(fs.readFileSync(state), bytes);
    assert.equal(sweep(t.vaultRoot, { harness: 'antigravity', source }).turns.imported, 1);
    assert.deepEqual(sidecars(), ['statev2.sqlite']);
    assert.deepEqual(fs.readFileSync(state), bytes);

    // A write-ahead log with no shared-memory file beside it: half set up, not read.
    fs.writeFileSync(`${state}-wal`, '');
    assert.deepEqual(origins(), BLIND);
    assert.deepEqual(sidecars(), ['statev2.sqlite', 'statev2.sqlite-wal']);
    fs.unlinkSync(`${state}-wal`);
    fs.unlinkSync(state);

    // Locked: a writer holds an open transaction in rollback-journal mode.
    db = build(state, 'DELETE');
    db.exec('BEGIN IMMEDIATE');
    db.prepare('INSERT INTO orchestration_v2_projection_subagents VALUES (?)').run('thread-one');
    try {
      assert.ok(sidecars().includes('statev2.sqlite-journal'));
      assert.deepEqual(origins(), BLIND);
    } finally {
      db.exec('ROLLBACK');
      db.close();
    }
    assert.deepEqual(origins(), { person: 1, delegated: 1, spawned: 1 });
  } finally {
    t.done();
  }
});

test('a row that cannot be read while no turn is open does not hold back the turns finished before it', () => {
  const t = setup();
  try {
    const file = codexFile(t.source);
    writeLines(file, [codexMeta('cdx-gap'), ...codexPlain('turn-a', AT, ASK, ANSWER)]);
    // It may have been a rollback, or anything else. What it took back is not known.
    fs.appendFileSync(file, '{"timestamp": "broken", "type": \n');
    appendLines(file, codexPlain('turn-b', AT_B, ASK_B, ANSWER_B));
    for (const dryRun of [true, false]) {
      const result = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun });
      assert.equal(result.lines.malformed, 1);
      assert.equal(result.turns[dryRun ? 'would_import' : 'imported'], 1);
      assert.deepEqual(result.skipped, { unreadable_row: 1 });
    }
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.ok(recs[0].raw.includes(ANSWER));
  } finally {
    t.done();
  }
});

test('mis-nested or unbalanced injected tags lose text and never keep any', () => {
  const t = setup();
  try {
    const MARKER = 'FIXTURE-MARKER';
    const typed = 'Summarize the fig pipeline stages.';
    // An outer pair around an inner opener that nothing closes.
    const nested = `${typed}\n<session_context><hook_context>FIXTURE-INNER</session_context>\n${MARKER}`;
    assert.equal(stripInjected(nested), typed);
    // A pair that closes in the wrong order.
    assert.equal(stripInjected(`${typed} <session_context>a<hook_context>b</session_context>${MARKER}</hook_context> ${MARKER}`), typed);
    // A closer with no opener before it: everything up to the last one is injected.
    assert.equal(stripInjected(`${MARKER}</hook_context>\n${typed}`), typed);
    assert.equal(stripInjected(`${MARKER}</session_context> ${MARKER} </hook_context> ${typed}`), typed);
    assert.equal(stripInjected(`${typed} ${MARKER}</hook_context>`), '');
    // Properly nested pairs still go on their own and leave the typed text around them.
    assert.equal(stripInjected(`Typed. <session_context>a<hook_context>b</hook_context>c</session_context> More.`), 'Typed.   More.');

    writeLines(geminiFile(t.source), [
      geminiHeader('gem-misnested'),
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', nested, 'Ingest, dry, press and ship.'),
      ...geminiTurn(2, '2026-03-04T10:05:00.000Z', `${MARKER}</hook_context>\nHow long is the damson window?`, 'The damson window is thirty days.'),
    ]);
    assert.equal(sweep(t.vaultRoot, { harness: 'gemini', source: t.source }).turns.imported, 2);
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    for (const rec of recs) assert.doesNotMatch(rec.raw, /FIXTURE-MARKER|FIXTURE-INNER|session_context|hook_context/);
  } finally {
    t.done();
  }
});

test('Codex commentary after tool work is the last word, so no earlier final_answer is restored', () => {
  const t = setup();
  try {
    const said = (turnId, phase, text) => ({
      timestamp: AT, type: 'response_item',
      payload: { type: 'message', role: 'assistant', phase, content: [{ type: 'output_text', text }], internal_chat_message_metadata_passthrough: { content_item_kinds: null, turn_id: turnId } },
    });
    const NOTE = 'Checking the retry path once more before the end.';
    const turn = (turnId, last) => [
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_started', turn_id: turnId } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'user_message', message: `${ASK} (${turnId})` } },
      said(turnId, 'final_answer', ANSWER),
      { timestamp: AT, type: 'response_item', payload: { type: 'function_call_output', output: 'FIXTURE-TOOL-RESULT' } },
      said(turnId, 'commentary', NOTE),
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_complete', turn_id: turnId, last_agent_message: last } },
    ];
    writeLines(codexFile(t.source), [
      codexMeta('cdx-commentary-last'),
      // The completion repeats the answer the turn kept working after.
      ...turn('turn-a', ANSWER),
      // The completion repeats the commentary, which is never a reply.
      ...turn('turn-b', NOTE),
    ]);
    for (const dryRun of [true, false]) {
      const result = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun });
      assert.equal(result.turns[dryRun ? 'would_import' : 'imported'], 0);
      assert.deepEqual(result.skipped, { no_final_reply: 2 });
    }
    assert.equal(records(t.vaultRoot).length, 0);
  } finally {
    t.done();
  }
});

test('an Antigravity conversation is a person only when two reads of the T3 state agree', () => {
  const t = setup();
  const { DatabaseSync } = require('node:sqlite');
  const { close, prepare } = DatabaseSync.prototype;
  try {
    const data = path.join(t.base, 'custom-data-dir');
    const source = path.join(data, 'providers', 'antigravity');
    const state = path.join(data, 'statev2.sqlite');
    for (const name of ['conv-one', 'conv-two']) {
      writeLines(antigravityFile(source, name), [
        agInput(0, '2026-07-08T14:00:00Z', `Describe the rollout order for ${name}.`),
        ...agReply(1, '2026-07-08T14:05:00Z', 'The decision is to ship to one region first.'),
      ]);
    }
    const db = new DatabaseSync(state);
    db.exec('CREATE TABLE orchestration_v2_projection_subagents (child_thread_id TEXT)');
    db.exec('CREATE TABLE orchestration_v2_projection_provider_threads (provider TEXT, thread_id TEXT, payload_json TEXT)');
    const thread = db.prepare('INSERT INTO orchestration_v2_projection_provider_threads VALUES (?, ?, ?)');
    thread.run('antigravity', 'thread-one', JSON.stringify({ nativeThreadRef: { nativeId: 'conv-one' } }));
    thread.run('antigravity', 'thread-two', JSON.stringify({ nativeThreadRef: { nativeId: 'conv-two' } }));
    db.close();
    const run = dryRun => sweep(t.vaultRoot, { harness: 'antigravity', source, dryRun });

    // Both reads agree.
    assert.deepEqual(run(true).origins, { person: 2 });

    // A delegation is committed after the first read closes and before the second opens.
    let reads = 0;
    let pending = false;
    DatabaseSync.prototype.prepare = function (sql) {
      if (sql.includes('orchestration_v2_projection_provider_threads')) pending = ++reads === 1;
      return prepare.call(this, sql);
    };
    DatabaseSync.prototype.close = function () {
      close.call(this);
      if (!pending) return;
      pending = false;
      const writer = new DatabaseSync(state);
      prepare.call(writer, 'INSERT INTO orchestration_v2_projection_subagents VALUES (?)').run('thread-one');
      close.call(writer);
    };
    const result = run(false);
    Object.assign(DatabaseSync.prototype, { close, prepare });
    assert.equal(reads, 2);
    assert.deepEqual(result.origins, { person: 1, unknown: 1 });
    assert.equal(result.turns.imported, 2);
    const recs = records(t.vaultRoot);
    const marked = recs.filter(rec => rec.metadata.sources.includes('origin:unknown'));
    assert.equal(marked.length, 1);
    assert.ok(marked[0].raw.includes('conv-one'));
    assert.equal(marked[0].metadata.sources.some(s => s.startsWith('t3-thread-id:')), false);
    const kept = recs.find(rec => rec.metadata.session_id === 'conv-two');
    assert.ok(kept && kept.metadata.sources.includes('t3-thread-id:thread-two'));
    // From then on both reads say delegated.
    assert.deepEqual(run(true).origins, { person: 1, delegated: 1 });
  } finally {
    Object.assign(DatabaseSync.prototype, { close, prepare });
    t.done();
  }
});

test('removing a nested injected block never builds a closing tag that was not in the text', () => {
  const t = setup();
  try {
    const MARKER = 'FIXTURE-MARKER';
    const typed = 'Summarize the fig pipeline stages.';
    // The outer closer is split around a whole inner block: taking the inner block out must not
    // join the two halves into a closer and so end the outer block early.
    const split = `${typed}\n<hook_context>FIXTURE-INNER </hook_<session_context>FIXTURE-NESTED</session_context>context>${MARKER}`;
    assert.equal(stripInjected(split), typed);
    // The same for an opener: the halves do not become one, so nothing after them is hidden.
    assert.equal(stripInjected(`${typed} <hook_<session_context>a</session_context>context>`), `${typed} <hook_ context>`);

    writeLines(geminiFile(t.source), [
      geminiHeader('gem-split-closer'),
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', split, 'Ingest, dry, press and ship.'),
    ]);
    assert.equal(sweep(t.vaultRoot, { harness: 'gemini', source: t.source }).turns.imported, 1);
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.doesNotMatch(recs[0].raw, /FIXTURE-MARKER|FIXTURE-INNER|FIXTURE-NESTED|session_context|hook_context/);
  } finally {
    t.done();
  }
});

test('a Codex assistant row with no text is still the last word: the completion restores nothing', () => {
  const t = setup();
  try {
    const row = (turnId, phase, content) => ({
      timestamp: AT, type: 'response_item',
      payload: { type: 'message', role: 'assistant', phase, content, internal_chat_message_metadata_passthrough: { content_item_kinds: null, turn_id: turnId } },
    });
    const turn = (turnId, rows) => [
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_started', turn_id: turnId } },
      { timestamp: AT, type: 'event_msg', payload: { type: 'user_message', message: `${ASK} (${turnId})` } },
      ...rows,
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_complete', turn_id: turnId, last_agent_message: ANSWER } },
    ];
    writeLines(codexFile(t.source), [
      codexMeta('cdx-empty-row'),
      // Commentary that holds only a refusal part.
      ...turn('turn-a', [row('turn-a', 'commentary', [{ type: 'refusal', refusal: 'FIXTURE-REFUSAL' }])]),
      // Commentary whose text is whitespace.
      ...turn('turn-b', [row('turn-b', 'commentary', [{ type: 'output_text', text: ' \n ' }])]),
      // An answer, then an empty row after it.
      ...turn('turn-c', [
        row('turn-c', 'final_answer', [{ type: 'output_text', text: ANSWER }]),
        row('turn-c', 'commentary', [{ type: 'output_text', text: '' }]),
      ]),
    ]);
    for (const dryRun of [true, false]) {
      const result = sweep(t.vaultRoot, { harness: 'codex', source: t.source, dryRun });
      assert.equal(result.turns[dryRun ? 'would_import' : 'imported'], 0);
      assert.deepEqual(result.skipped, { no_final_reply: 3 });
    }
    assert.equal(records(t.vaultRoot).length, 0);
  } finally {
    t.done();
  }
});

test('a T3 state database that cannot be looked at means unknown, and the sweep goes on', () => {
  const t = setup();
  const { statSync } = fs;
  try {
    const { DatabaseSync } = require('node:sqlite');
    const data = path.join(t.base, 'custom-data-dir');
    const source = path.join(data, 'providers', 'antigravity');
    const state = path.join(data, 'statev2.sqlite');
    writeLines(antigravityFile(source, 'conv-one'), [
      agInput(0, '2026-07-08T14:00:00Z', 'Describe the rollout order for conv-one.'),
      ...agReply(1, '2026-07-08T14:05:00Z', 'The decision is to ship to one region first.'),
    ]);
    const db = new DatabaseSync(state);
    db.exec('CREATE TABLE orchestration_v2_projection_subagents (child_thread_id TEXT)');
    db.exec('CREATE TABLE orchestration_v2_projection_provider_threads (provider TEXT, thread_id TEXT, payload_json TEXT)');
    db.prepare('INSERT INTO orchestration_v2_projection_provider_threads VALUES (?, ?, ?)')
      .run('antigravity', 'thread-one', JSON.stringify({ nativeThreadRef: { nativeId: 'conv-one' } }));
    db.close();
    const run = () => sweep(t.vaultRoot, { harness: 'antigravity', source, dryRun: true });
    assert.deepEqual(run().origins, { person: 1 });

    // Refused on every look, then only from the second read on.
    for (const allowed of [0, 1]) {
      let looks = 0;
      fs.statSync = function (file, ...rest) {
        if (String(file) === state && looks++ >= allowed * 2) {
          throw Object.assign(new Error('EACCES: permission denied, stat'), { code: 'EACCES' });
        }
        return statSync.call(this, file, ...rest);
      };
      let result;
      try {
        result = run();
      } finally {
        fs.statSync = statSync;
      }
      assert.ok(looks > allowed * 2);
      assert.deepEqual(result.origins, { unknown: 1 });
      assert.equal(result.turns.would_import, 1);
    }
  } finally {
    fs.statSync = statSync;
    t.done();
  }
});

test('the parts of one prompt are screened as one text: one torn part and none of them stands', () => {
  const t = setup();
  try {
    const event = message => ({ timestamp: AT, type: 'event_msg', payload: { type: 'user_message', message } });
    const turn = (turnId, messages) => [
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_started', turn_id: turnId } },
      ...messages.map(event),
      { timestamp: AT, type: 'event_msg', payload: { type: 'task_complete', turn_id: turnId, last_agent_message: `${ANSWER} (${turnId})` } },
    ];
    const chunks = Array.from({ length: 8 }, (_, n) => `FIXTURE-CHUNK-${n}`);
    writeLines(codexFile(t.source), [
      codexMeta('cdx-split-parts'),
      // An opener in one part, with nothing to close it.
      ...turn('turn-a', ['Describe the rollout.\n<hook_context>FIXTURE-ONE', 'FIXTURE-TWO']),
      // The closer arrives in a third part.
      ...turn('turn-b', ['Describe the cutover.\n<hook_context>FIXTURE-ONE', 'FIXTURE-TWO', '</hook_context>']),
      // A closer with no opener: the parts before it were injected.
      ...turn('turn-c', ['FIXTURE-ONE', 'FIXTURE-TWO</session_context>\nDescribe the rollback.']),
      // Nothing typed is left at all.
      ...turn('turn-d', ['<hook_context>FIXTURE-ONE', 'FIXTURE-TWO']),
      // The part that closes the inner block also closes an outer one that covers the first part.
      ...turn('turn-e', ['FIXTURE-ONE', '<hook_context>FIXTURE-TWO', 'FIXTURE-TWO</hook_context> FIXTURE-ONE </session_context>']),
      // The closer sits in a part past the limit on parts kept.
      ...turn('turn-f', [...chunks, '</hook_context>\nDescribe the failover after eight chunks.']),
      // Whole parts stand: a block that opens and closes inside one part only takes itself.
      ...turn('turn-g', ['<hook_context>FIXTURE-ONE</hook_context>', 'Describe the canary stage.']),
    ]);
    const result = sweep(t.vaultRoot, { harness: 'codex', source: t.source });
    assert.equal(result.turns.imported, 1);
    assert.deepEqual(result.skipped, { injected_preamble: 6 });
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.doesNotMatch(recs[0].raw, /FIXTURE-ONE|FIXTURE-TWO|FIXTURE-CHUNK|hook_context|session_context/);
    assert.ok(recs[0].raw.includes('Describe the canary stage.'));
  } finally {
    t.done();
  }
});

test('an injected tag is known in any letter case and with space or attributes inside it', () => {
  const typed = 'Summarize the fig pipeline stages.';
  assert.equal(stripInjected(`${typed} <HOOK_CONTEXT>FIXTURE-ONE</HOOK_CONTEXT>`), typed);
  assert.equal(stripInjected(`${typed} <hook_context >FIXTURE-ONE</hook_context >`), typed);
  assert.equal(stripInjected(`${typed} <Hook_Context kind="x">FIXTURE-ONE</hook_context>`), typed);
  assert.equal(stripInjected(`${typed} <SESSION_CONTEXT\n>FIXTURE-ONE`), typed);
  assert.equal(stripInjected(`FIXTURE-ONE</System-Reminder > ${typed}`), typed);
});

test('an Antigravity request torn by an injected tag keeps only what is surely typed', () => {
  const t = setup();
  try {
    const source = path.join(t.base, 'ag');
    let step = 0;
    const turn = content => {
      const at = step;
      step += 4;
      return [
        { step_index: at, source: 'USER_EXPLICIT', type: 'USER_INPUT', status: 'DONE', created_at: `2026-07-08T14:${String(at).padStart(2, '0')}:00Z`, content },
        ...agReply(at + 1, `2026-07-08T14:${String(at + 1).padStart(2, '0')}:00Z`, `The decision is to ship region ${at} first.`),
      ];
    };
    const meta = '<ADDITIONAL_METADATA>\nFIXTURE-META\n</ADDITIONAL_METADATA>';
    writeLines(antigravityFile(source, 'conv-torn'), [
      // An opener inside the request, and a wrapper of the harness before it.
      ...turn('<t3_code_instructions>\nFIXTURE-OUTSIDE\n</t3_code_instructions>\n<USER_REQUEST>\nDescribe the rollout plan.\n<hook_context>FIXTURE-INSIDE\n</USER_REQUEST>'),
      // A closer inside the request, and a wrapper of the harness after it.
      ...turn('<USER_REQUEST>\nFIXTURE-INSIDE</hook_context>\nDescribe the rollback plan.\n</USER_REQUEST>\n<SYSTEM_MESSAGE>\nFIXTURE-OUTSIDE\n</SYSTEM_MESSAGE>'),
      // Nothing typed inside the request at all, either way round.
      ...turn(`<USER_REQUEST>\n<hook_context>FIXTURE-INSIDE\n</USER_REQUEST>\n${meta}`),
      ...turn(`<USER_REQUEST>\nFIXTURE-INSIDE</hook_context>\n</USER_REQUEST>\n${meta}`),
      // An injected block that runs across the end of the request.
      ...turn('<USER_REQUEST>\nDescribe the freeze. <hook_context>FIXTURE-INSIDE</USER_REQUEST> FIXTURE-OUTSIDE </hook_context>'),
      // An injected opener left outside the request, with a request tag of its own after it.
      ...turn('<ADDITIONAL_METADATA>\n<USER_REQUEST>FIXTURE-INSIDE in the metadata block</USER_REQUEST>\n<USER_REQUEST>\nDescribe the thaw.\n</USER_REQUEST>'),
      // A request inside a request, and two requests side by side.
      ...turn('<USER_REQUEST>\nFIXTURE-OUTSIDE <USER_REQUEST>FIXTURE-INSIDE</USER_REQUEST> tail\n</USER_REQUEST>'),
      ...turn('<USER_REQUEST>FIXTURE-INSIDE the first block</USER_REQUEST>\n<USER_REQUEST>FIXTURE-OUTSIDE the second</USER_REQUEST>'),
    ]);
    const result = sweep(t.vaultRoot, { harness: 'antigravity', source });
    assert.equal(result.turns.imported, 2);
    assert.deepEqual(result.skipped, { injected_preamble: 6 });
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    for (const rec of recs) assert.doesNotMatch(rec.raw, /FIXTURE-|USER_REQUEST|hook_context|METADATA|t3_code|SYSTEM_MESSAGE/);
    for (const typed of ['Describe the rollout plan.', 'Describe the rollback plan.']) {
      assert.equal(recs.filter(rec => rec.raw.includes(typed)).length, 1);
    }
  } finally {
    t.done();
  }
});

test('a T3 Code prompt inside an Antigravity request gives up only its inner request block', () => {
  const t = setup();
  try {
    const source = path.join(t.base, 'ag');
    let step = 0;
    const turn = content => {
      const at = step;
      step += 4;
      return [
        { step_index: at, source: 'USER_EXPLICIT', type: 'USER_INPUT', status: 'DONE', created_at: `2026-07-09T14:${String(at).padStart(2, '0')}:00Z`, content },
        ...agReply(at + 1, `2026-07-09T14:${String(at + 1).padStart(2, '0')}:00Z`, `The decision is to ship zone ${at} first.`),
      ];
    };
    const meta = '<ADDITIONAL_METADATA>\nFIXTURE-META\n</ADDITIONAL_METADATA>';
    const rules = '<t3_code_instructions>\nFIXTURE-RULES <cmd>fixture</cmd>\n</t3_code_instructions>';
    const notes = '<runtime_info>FIXTURE-NOTES</runtime_info>';
    const wrap = inner => `<USER_REQUEST>\n${inner}\n</USER_REQUEST>\n${meta}`;
    writeLines(antigravityFile(source, 'conv-t3'), [
      // The plain shape, with runtime notes after and with nothing after.
      ...turn(wrap(`${rules}\n\n<user_request>\nDescribe the harbor plan.\n</user_request>\n\n${notes}`)),
      ...turn(wrap(`${rules}\n<user_request>Describe the depot plan.</user_request>`)),
      ...turn(wrap(`${rules}\n<user_request>Describe the ferry plan.</user_request>\n<workspace_folders>FIXTURE-NOTES</workspace_folders>`)),
      // Something typed after the inner block: nothing is unwrapped, so nothing typed is lost.
      ...turn(wrap(`${rules}\n<user_request>Describe the canal plan.</user_request>\nKEPT-ATTACHMENT\n${notes}`)),
      // A second inner tag: which block was typed is not known, so the whole request stays.
      ...turn(wrap(`${rules}\n<user_request>Describe the quay plan.</user_request>\n${notes}\n<user_request>KEPT-SECOND</user_request>`)),
    ]);
    const result = sweep(t.vaultRoot, { harness: 'antigravity', source });
    assert.equal(result.turns.imported, 5);
    assert.deepEqual(result.skipped, {});
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 5);
    const holding = typed => {
      const found = recs.filter(rec => rec.raw.includes(typed));
      assert.equal(found.length, 1);
      return found[0].raw;
    };
    for (const typed of ['Describe the harbor plan.', 'Describe the depot plan.', 'Describe the ferry plan.']) {
      assert.doesNotMatch(holding(typed), /FIXTURE-|USER_REQUEST|user_request|t3_code|runtime_info|workspace_folders|METADATA/);
    }
    assert.match(holding('Describe the canal plan.'), /KEPT-ATTACHMENT/);
    assert.match(holding('Describe the quay plan.'), /KEPT-SECOND/);
    for (const rec of recs) assert.doesNotMatch(rec.raw, /FIXTURE-META|USER_REQUEST|METADATA/);
  } finally {
    t.done();
  }
});

test('a T3 data directory linked into or through on the way to an Antigravity log still counts', { skip: process.platform === 'win32' }, () => {
  const t = setup();
  try {
    const origins = at => sweep(t.vaultRoot, { harness: 'antigravity', source: at, dryRun: true }).origins;
    const lines = [
      agInput(0, '2026-07-08T14:00:00Z', 'Describe the rollout order for conv-one.'),
      ...agReply(1, '2026-07-08T14:05:00Z', 'The decision is to ship to one region first.'),
    ];
    // The log lives in a T3 data directory and is linked in under a brain that is not in one.
    const inside = antigravityFile(path.join(t.base, 'data-one', 'providers', 'antigravity'), 'conv-one');
    writeLines(inside, lines);
    const plain = path.join(t.base, 'plain', '0'.repeat(64), 'antigravity-acp', 'brain', 'conv-one');
    fs.mkdirSync(plain, { recursive: true });
    fs.symlinkSync(path.dirname(path.dirname(inside)), path.join(plain, '.system_generated'), 'dir');
    assert.deepEqual(origins(path.join(t.base, 'plain')), { unknown: 1 });
    // The brain inside a T3 data directory is itself a link to storage outside it, and is
    // reached through one more link.
    const outside = path.join(t.base, 'storage', 'brain');
    writeLines(path.join(outside, 'conv-one', '.system_generated', 'logs', 'transcript_full.jsonl'), lines);
    const acp = path.join(t.base, 'data-two', 'providers', 'antigravity', '0'.repeat(64), 'antigravity-acp');
    fs.mkdirSync(acp, { recursive: true });
    fs.symlinkSync(outside, path.join(acp, 'brain'), 'dir');
    fs.symlinkSync(path.join(acp, 'brain'), path.join(t.base, 'shortcut'), 'dir');
    assert.deepEqual(origins(path.join(t.base, 'shortcut')), { unknown: 1 });
  } finally {
    t.done();
  }
});

test('nothing is taken out of a prompt after it is screened: a tag split by a NUL is still a tag', () => {
  const t = setup();
  try {
    const typed = 'Summarize the fig pipeline stages.';
    writeLines(geminiFile(t.source), [
      geminiHeader('gem-nul-tag'),
      ...geminiTurn(1, '2026-03-04T10:00:00.000Z', `${typed}\n<hook_\u0000context>FIXTURE-THREE`, 'Ingest, dry, press and ship.'),
    ]);
    const source = path.join(t.base, 'ag');
    writeLines(antigravityFile(source, 'conv-nul'), [
      {
        step_index: 0, source: 'USER_EXPLICIT', type: 'USER_INPUT', status: 'DONE', created_at: '2026-07-08T14:00:00Z',
        content: '<ADDITIONAL_\u0000METADATA><USER_REQUEST>FIXTURE-THREE</USER_REQUEST></ADDITIONAL_\u0000METADATA>\n<USER_REQUEST>\nDescribe the rollout order for conv-nul.\n</USER_REQUEST>',
      },
      ...agReply(1, '2026-07-08T14:05:00Z', 'The decision is to ship to one region first.'),
    ]);
    assert.equal(sweep(t.vaultRoot, { harness: 'gemini', source: t.source }).turns.imported, 1);
    assert.equal(sweep(t.vaultRoot, { harness: 'antigravity', source }).turns.imported, 1);
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 2);
    for (const rec of recs) assert.doesNotMatch(rec.raw, /FIXTURE-THREE|hook_|METADATA/);
    assert.ok(recs.some(rec => rec.raw.includes(typed)));
    assert.ok(recs.some(rec => rec.raw.includes('Describe the rollout order for conv-nul.')));
  } finally {
    t.done();
  }
});

test('an Antigravity request tag inside injected metadata is not what the person typed', () => {
  const t = setup();
  try {
    const source = path.join(t.base, 'ag');
    const input = (step, content) => ({ step_index: step, source: 'USER_EXPLICIT', type: 'USER_INPUT', status: 'DONE', created_at: `2026-07-08T14:0${step}:00Z`, content });
    writeLines(antigravityFile(source, 'conv-meta'), [
      // The metadata comes first and carries a request tag of its own.
      input(0, '<ADDITIONAL_METADATA>\n<USER_REQUEST>FIXTURE-HIDDEN-FOUR-METADATA-TEXT</USER_REQUEST>\n</ADDITIONAL_METADATA>\n<USER_REQUEST>\nDescribe the rollout order for the first region.\n</USER_REQUEST>'),
      ...agReply(1, '2026-07-08T14:01:00Z', 'The decision is to ship to one region first.'),
      // Only the metadata has one: nothing was typed.
      input(4, '<ADDITIONAL_METADATA>\n<USER_REQUEST>FIXTURE-HIDDEN-FOUR-METADATA-TEXT</USER_REQUEST>\n</ADDITIONAL_METADATA>'),
      ...agReply(5, '2026-07-08T14:05:00Z', 'The decision is to hold the second region a week.'),
    ]);
    const result = sweep(t.vaultRoot, { harness: 'antigravity', source });
    assert.equal(result.turns.imported, 1);
    assert.deepEqual(result.skipped, { injected_preamble: 1 });
    const recs = records(t.vaultRoot);
    assert.equal(recs.length, 1);
    assert.doesNotMatch(recs[0].raw, /FIXTURE-HIDDEN|METADATA|USER_REQUEST/);
    assert.ok(recs[0].raw.includes('Describe the rollout order for the first region.'));
  } finally {
    t.done();
  }
});

test('a link to an Antigravity brain inside a T3 data directory is still inside it', { skip: process.platform === 'win32' }, () => {
  const t = setup();
  try {
    const data = path.join(t.base, 'custom-data-dir');
    const source = path.join(data, 'providers', 'antigravity');
    const file = antigravityFile(source, 'conv-one');
    writeLines(file, [
      agInput(0, '2026-07-08T14:00:00Z', 'Describe the rollout order for conv-one.'),
      ...agReply(1, '2026-07-08T14:05:00Z', 'The decision is to ship to one region first.'),
    ]);
    const brain = path.dirname(path.dirname(path.dirname(path.dirname(file))));
    const origins = at => sweep(t.vaultRoot, { harness: 'antigravity', source: at, dryRun: true }).origins;
    // No state database: nothing is known, by any road to the logs.
    assert.deepEqual(origins(source), { unknown: 1 });
    const links = path.join(t.base, 'links');
    fs.mkdirSync(links);
    for (const [name, target] of [['to-source', source], ['to-brain', brain]]) {
      fs.symlinkSync(target, path.join(links, name), 'dir');
      assert.deepEqual(origins(path.join(links, name)), { unknown: 1 }, name);
    }
  } finally {
    t.done();
  }
});

test('what a T3 Code unwrap throws away is screened, and what is typed after the notes is kept', () => {
  const t = setup();
  try {
    const source = path.join(t.base, 'ag');
    let step = 0;
    const turn = content => {
      const at = step;
      step += 4;
      return [
        { step_index: at, source: 'USER_EXPLICIT', type: 'USER_INPUT', status: 'DONE', created_at: `2026-07-10T14:${String(at).padStart(2, '0')}:00Z`, content },
        ...agReply(at + 1, `2026-07-10T14:${String(at + 1).padStart(2, '0')}:00Z`, `The decision is to ship zone ${at} first.`),
      ];
    };
    const wrap = inner => `<USER_REQUEST>${inner}</USER_REQUEST>`;
    const rules = '<t3_code_instructions>Rules.</t3_code_instructions>';
    writeLines(antigravityFile(source, 'conv-t3-torn'), [
      // An injected opener left in the instructions: the inner block may be injected text.
      ...turn(wrap('<t3_code_instructions>Rules. <hook_context></t3_code_instructions><user_request>FIXTURE-INJECTED-WRAPPER-PAYLOAD</user_request>')),
      // The same, left in the notes after the block.
      ...turn(wrap(`${rules}<user_request>FIXTURE-INJECTED-NOTES-PAYLOAD</user_request><runtime_info>Notes. </hook_context></runtime_info>`)),
      // Typed after a whole notes block: nothing is unwrapped, so the line is not lost.
      ...turn(wrap(`${rules}<user_request>Describe the blue region plan.</user_request><runtime_info>Fixture notes.</runtime_info>\nKeep the blue region on hold.`)),
    ]);
    const result = sweep(t.vaultRoot, { harness: 'antigravity', source });
    assert.equal(result.turns.imported, 1);
    assert.deepEqual(result.skipped, { injected_preamble: 2 });
    const all = records(t.vaultRoot).map(record => JSON.stringify(record)).join('\n');
    assert.ok(!all.includes('FIXTURE-INJECTED-WRAPPER-PAYLOAD'));
    assert.ok(!all.includes('FIXTURE-INJECTED-NOTES-PAYLOAD'));
    assert.ok(all.includes('Keep the blue region on hold.'));
  } finally {
    t.done();
  }
});

test('an injected tag split across the parts of one Codex prompt is still a tag', () => {
  const t = setup();
  try {
    const source = path.join(t.base, 'codex');
    const turn = (id, minute, parts) => [
      { timestamp: `2026-05-06T08:${minute}:00.000Z`, type: 'event_msg', payload: { type: 'task_started', turn_id: id } },
      ...parts.map(message => ({ timestamp: `2026-05-06T08:${minute}:00.000Z`, type: 'event_msg', payload: { type: 'user_message', message } })),
      { timestamp: `2026-05-06T08:${minute}:30.000Z`, type: 'event_msg', payload: { type: 'task_complete', turn_id: id, last_agent_message: `The decision is to roll out stage ${minute} first.` } },
    ];
    const filler = Array.from({ length: 8 }, (_, n) => `Describe fixture rollout step ${n}.`);
    writeLines(codexFile(source), [
      codexMeta('session-fixture-split'),
      ...turn('turn-open', '01', ['Describe the fixture rollout plan. <hook_context', '>\nFIXTURE-INJECTED-PAYLOAD-A']),
      ...turn('turn-close', '02', ['FIXTURE-INJECTED-PAYLOAD-B</hook_context', '>\nDescribe the fixture rollout plan.']),
      ...turn('turn-name', '03', ['Describe the fixture rollout plan. <hook_con', 'text>\nFIXTURE-INJECTED-PAYLOAD-C']),
      ...turn('turn-three', '04', ['Describe the fixture rollout plan. <hook_', 'con', 'text>\nFIXTURE-INJECTED-PAYLOAD-D']),
      // Past the part limit, where the parts are no longer held.
      ...turn('turn-over', '05', [...filler, 'Then stop. <hook_context', '>\nFIXTURE-INJECTED-PAYLOAD-E']),
      // An ordinary angle bracket at a seam is not a tag.
      ...turn('turn-plain', '06', ['Describe the fixture rollout plan where a <', 'b > c holds for KEPT-PLAIN.']),
    ]);
    const result = sweep(t.vaultRoot, { harness: 'codex', source });
    const all = records(t.vaultRoot).map(record => JSON.stringify(record)).join('\n');
    assert.ok(!all.includes('FIXTURE-INJECTED-PAYLOAD'));
    assert.ok(all.includes('KEPT-PLAIN'));
    assert.equal(result.turns.imported, 1);
    assert.deepEqual(result.skipped, { injected_preamble: 5 });
  } finally {
    t.done();
  }
});

test('Antigravity text before a tool part of the same response is not the final reply', () => {
  const t = setup();
  try {
    const source = path.join(t.base, 'ag');
    const reply = (step, minute, content) => [
      { step_index: step, source: 'MODEL', type: 'PLANNER_RESPONSE', status: 'DONE', created_at: `2026-07-11T14:${minute}:30Z`, content },
      { step_index: step + 1, source: 'SYSTEM', type: 'CHECKPOINT', status: 'DONE', created_at: `2026-07-11T14:${minute}:30Z`, content: 'FIXTURE-CHECKPOINT-BODY' },
    ];
    writeLines(antigravityFile(source, 'conv-inline'), [
      agInput(0, '2026-07-11T14:00:00Z', 'Describe the fixture harbor plan in full.'),
      ...reply(1, '00', [{ type: 'text', text: 'FIXTURE-NARRATION I am checking the harbor.' }, { type: 'tool_result', text: 'FIXTURE-TOOL-RESULT' }]),
      agInput(4, '2026-07-11T14:04:00Z', 'Describe the fixture depot plan in full.'),
      ...reply(5, '04', [{ type: 'text', text: 'FIXTURE-NARRATION I am checking the depot.' }, { type: 'tool_result', text: 'FIXTURE-TOOL-RESULT' }, { type: 'thinking', text: 'FIXTURE-THOUGHT' }, { type: 'text', text: 'The decision is to open the depot first.' }]),
    ]);
    const result = sweep(t.vaultRoot, { harness: 'antigravity', source });
    assert.equal(result.turns.imported, 1);
    assert.deepEqual(result.skipped, { no_final_reply: 1 });
    const all = records(t.vaultRoot).map(record => JSON.stringify(record)).join('\n');
    assert.ok(!all.includes('FIXTURE-NARRATION'));
    assert.ok(!all.includes('FIXTURE-TOOL-RESULT'));
    assert.ok(all.includes('open the depot first'));
  } finally {
    t.done();
  }
});

test('a link in the middle of the path to an Antigravity brain still leads through its T3 data directory', { skip: process.platform === 'win32' }, () => {
  const t = setup();
  try {
    const install = path.join(t.base, 'data', 'providers', 'antigravity', 'install');
    const outside = path.join(t.base, 'storage', 'acp');
    const log = path.join(outside, 'brain', 'conv-linked', '.system_generated', 'logs', 'transcript_full.jsonl');
    writeLines(log, [
      agInput(0, '2026-07-12T14:00:00Z', 'Describe the fixture harbor plan in full.'),
      ...agReply(1, '2026-07-12T14:00:30Z', 'The decision is to open the harbor first.'),
    ]);
    fs.mkdirSync(install, { recursive: true });
    fs.symlinkSync(outside, path.join(install, 'antigravity-acp'), 'dir');
    const shortcut = path.join(t.base, 'shortcut');
    fs.symlinkSync(install, shortcut, 'dir');
    // No state database: who started the conversation is not known, by either road.
    for (const source of [install, shortcut, path.join(shortcut, 'antigravity-acp'), path.join(shortcut, 'antigravity-acp', 'brain')]) {
      assert.deepEqual(sweep(t.vaultRoot, { harness: 'antigravity', source, dryRun: true }).origins, { unknown: 1 }, source.slice(t.base.length));
    }
  } finally {
    t.done();
  }
});

test('sweep follow-ups: stale stage cleanup, sameFile inode check, Gemini warning row, and Antigravity attachment tags (issue #7)', () => {
  const { sameFile, statExact } = require('../lib/vault/sweep');
  const t = setup();
  try {
    // 1. Stale stage-*.tmp files are cleaned up on non-dry-run sweep; fresh ones remain.
    const runtime = path.join(t.vaultRoot, '.00system');
    const staleStage = path.join(runtime, 'stage-00000000-0000-4000-8000-000000000001.tmp');
    const freshStage = path.join(runtime, 'stage-00000000-0000-4000-8000-000000000002.tmp');
    fs.writeFileSync(staleStage, 'abandoned');
    fs.writeFileSync(freshStage, 'in-flight');
    const oldTime = new Date(Date.now() - 60 * 60 * 1000);
    fs.utimesSync(staleStage, oldTime, oldTime);

    // 2. Gemini warning bookkeeping row after an answer leaves the final reply standing.
    const gemAt = n => `2026-08-01T10:0${n}:00.000Z`;
    writeLines(geminiFile(t.source), [
      geminiHeader('gem-warning-bookkeeping'),
      { id: 'u1', timestamp: gemAt(1), type: 'user', content: [{ text: 'Confirm the harbor staging schedule.' }] },
      { id: 'g1', timestamp: gemAt(1), type: 'gemini', content: 'The decision is to stage harbor shipments on Fridays.' },
      { id: 'w1', timestamp: gemAt(1), type: 'warning', content: 'Context window approaching soft limit.' },
    ]);
    const gemRes = sweep(t.vaultRoot, { harness: 'gemini', source: t.source });
    assert.equal(gemRes.turns.imported, 1);
    assert.equal(fs.existsSync(staleStage), false, 'stale stage file should be cleaned');
    assert.equal(fs.existsSync(freshStage), true, 'fresh stage file should be preserved');

    // 3. sameFile notices a replacement file with identical size and mtime (different inode).
    const f1 = path.join(t.base, 'log-a.jsonl');
    const f2 = path.join(t.base, 'log-b.jsonl');
    fs.writeFileSync(f1, '1234567890');
    fs.writeFileSync(f2, 'abcdefghij');
    const fixed = new Date('2026-08-01T12:00:00.000Z');
    fs.utimesSync(f1, fixed, fixed);
    fs.utimesSync(f2, fixed, fixed);
    assert.equal(sameFile(statExact(f1), statExact(f2)), false);
    assert.equal(sameFile(statExact(f1), statExact(f1)), true);
    // Windows ids this close become the same ordinary number. Nothing else differs here.
    const near = [0x0050000000123441n, 0x0050000000123442n];
    assert.equal(Number(near[0]), Number(near[1]));
    const stat = { size: 10n, mtimeNs: 1n, ctimeNs: 1n, dev: 1n };
    assert.equal(sameFile({ ...stat, ino: near[0] }, { ...stat, ino: near[1] }), false);

    // 4. Antigravity T3 Code wrapper with <attached_files> after </user_request> unwraps cleanly.
    const agSource = path.join(t.base, 'ag-attach');
    const wrapped = '<USER_REQUEST><t3_code_instructions>Rules.</t3_code_instructions><user_request>Describe the cedar rollout plan.</user_request><runtime_info>Info.</runtime_info><attached_files>notes.md</attached_files></USER_REQUEST>';
    writeLines(antigravityFile(agSource, 'conv-attach'), [
      { step_index: 0, source: 'USER_EXPLICIT', type: 'USER_INPUT', status: 'DONE', created_at: '2026-08-01T14:00:00Z', content: wrapped },
      ...agReply(1, '2026-08-01T14:00:30Z', 'The decision is to ship cedar in phase two.'),
    ]);
    const agRes = sweep(t.vaultRoot, { harness: 'antigravity', source: agSource });
    assert.equal(agRes.turns.imported, 1);
    const agRec = records(t.vaultRoot).find(r => r.metadata.sources && r.metadata.sources.includes('sweep:antigravity'));
    assert.ok(agRec);
    assert.ok(agRec.raw.includes('Describe the cedar rollout plan.'));
    assert.ok(!agRec.raw.includes('t3_code_instructions'));

    // 5. Sibling attachment blocks with user text between them must not discard the text between them.
    const agSiblingSource = path.join(t.base, 'ag-sibling');
    const siblingWrapped = '<USER_REQUEST><t3_code_instructions>Rules.</t3_code_instructions><user_request>Describe the cedar rollout plan.</user_request><attached_files>a.md</attached_files>\nKeep cedar phase two pinned.\n<attached_files>b.md</attached_files></USER_REQUEST>';
    writeLines(antigravityFile(agSiblingSource, 'conv-sibling'), [
      { step_index: 0, source: 'USER_EXPLICIT', type: 'USER_INPUT', status: 'DONE', created_at: '2026-08-01T15:00:00Z', content: siblingWrapped },
      ...agReply(1, '2026-08-01T15:00:30Z', 'The decision is to keep cedar phase two pinned.'),
    ]);
    const agSibRes = sweep(t.vaultRoot, { harness: 'antigravity', source: agSiblingSource });
    assert.equal(agSibRes.turns.imported, 1);
    const agSibRec = records(t.vaultRoot).find(r => r.raw.includes('keep cedar phase two pinned'));
    assert.ok(agSibRec);
    assert.ok(agSibRec.raw.includes('Keep cedar phase two pinned.'));

    // 6. Codex split-tag rejection in typed prompt does not fall back to labelled prompt view.
    const cdxSource = path.join(t.base, 'codex-split-fallback');
    writeLines(codexFile(cdxSource), [
      codexMeta('cdx-split-no-fallback'),
      { timestamp: '2026-08-01T16:00:00.000Z', type: 'event_msg', payload: { type: 'task_started', turn_id: 'turn-split' } },
      { timestamp: '2026-08-01T16:00:00.000Z', type: 'event_msg', payload: { type: 'user_message', message: 'Check <hook_' } },
      { timestamp: '2026-08-01T16:00:00.000Z', type: 'event_msg', payload: { type: 'user_message', message: 'context> payload' } },
      { timestamp: '2026-08-01T16:00:01.000Z', type: 'response_item', payload: { type: 'message', role: 'user', internal_chat_message_metadata_passthrough: { content_item_kinds: ['user.text'], turn_id: 'turn-split' }, content: [{ type: 'input_text', text: 'FIXTURE-FALLBACK-PROMPT should not be used' }] } },
      { timestamp: '2026-08-01T16:00:30.000Z', type: 'event_msg', payload: { type: 'task_complete', turn_id: 'turn-split', last_agent_message: 'The decision is to reject split-tag fallbacks.' } },
    ]);
    const cdxRes = sweep(t.vaultRoot, { harness: 'codex', source: cdxSource });
    assert.equal(cdxRes.turns.imported, 0);
    assert.deepEqual(cdxRes.skipped, { injected_preamble: 1 });
  } finally {
    t.done();
  }
});

test('Antigravity sweep stamps t3-thread-id only when unambiguously confirmed across both state reads', () => {
  const t = setup();
  const { DatabaseSync } = require('node:sqlite');
  const { close, prepare } = DatabaseSync.prototype;
  try {
    const data = path.join(t.base, 't3-data');
    const source = path.join(data, 'providers', 'antigravity');
    const state = path.join(data, 'statev2.sqlite');
    const addConv = (root, name) => writeLines(antigravityFile(root, name), [
      agInput(0, '2026-08-05T10:00:00Z', `Describe the fixture deployment order for ${name}.`),
      ...agReply(1, '2026-08-05T10:02:00Z', `The decision is to deploy ${name} in two stages.`),
    ]);

    const convs = [
      'conv-uuid',
      'conv-launch',
      'conv-dup-same',
      'conv-max-len',
      'conv-conflict',
      'conv-null-tid',
      'conv-blank-tid',
      'conv-partial-null',
      'conv-bad-newline',
      'conv-ls-tid',
      'conv-ps-tid',
      'conv-nul-tid',
      'conv-blob-tid',
      'conv-too-long',
      'conv-secret-tid',
      'conv-short-secret-tid',
      'conv-unmapped',
    ];
    for (const name of convs) addConv(source, name);

    const standalone = path.join(t.base, 'standalone-ag');
    addConv(standalone, 'conv-standalone');

    const db = new DatabaseSync(state);
    db.exec('CREATE TABLE orchestration_v2_projection_subagents (child_thread_id TEXT)');
    db.exec('CREATE TABLE orchestration_v2_projection_provider_threads (provider TEXT, thread_id TEXT, payload_json TEXT)');
    const insert = db.prepare('INSERT INTO orchestration_v2_projection_provider_threads VALUES (?, ?, ?)');
    const native = id => JSON.stringify({ nativeThreadRef: { nativeId: id } });
    const uuidTid = '11111111-2222-4333-8444-555555555555';
    const launchTid = 'mcp:launch:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    const maxLenTid = 't'.repeat(227);

    insert.run('antigravity', uuidTid, native('conv-uuid'));
    insert.run('antigravity', launchTid, native('conv-launch'));
    // Two rows agreeing on the same thread_id still resolve unambiguously.
    insert.run('antigravity', 'thread-dup-same', native('conv-dup-same'));
    insert.run('antigravity', 'thread-dup-same', native('conv-dup-same'));
    // Exact schema reference cap (13-char prefix + 227-char id = 240) is stamped.
    insert.run('antigravity', maxLenTid, native('conv-max-len'));
    // Conflicting thread_ids for the same native conversation must never guess.
    insert.run('antigravity', 'thread-conflict-a', native('conv-conflict'));
    insert.run('antigravity', 'thread-conflict-b', native('conv-conflict'));
    // Missing / blank / partial-null / malformed / NUL / blob / oversized / credential-like thread_ids are omitted safely without dropping the turn.
    insert.run('antigravity', null, native('conv-null-tid'));
    insert.run('antigravity', '   ', native('conv-blank-tid'));
    insert.run('antigravity', 'thread-partial', native('conv-partial-null'));
    insert.run('antigravity', null, native('conv-partial-null'));
    insert.run('antigravity', 'thread-line1\nthread-line2', native('conv-bad-newline'));
    insert.run('antigravity', 'a\u2028b', native('conv-ls-tid'));
    insert.run('antigravity', 'a\u2029b', native('conv-ps-tid'));
    db.prepare("INSERT INTO orchestration_v2_projection_provider_threads VALUES ('antigravity', 'thread-nul' || char(0) || 'tail', ?)")
      .run(native('conv-nul-tid'));
    db.prepare("INSERT INTO orchestration_v2_projection_provider_threads VALUES ('antigravity', X'61ff62', ?)")
      .run(native('conv-blob-tid'));
    insert.run('antigravity', 't'.repeat(228), native('conv-too-long'));
    insert.run('antigravity', 'password=fixture-not-real-1', native('conv-secret-tid'));
    insert.run('antigravity', 'password=abcdef', native('conv-short-secret-tid'));
    // Another provider's mapping does not apply to Antigravity.
    insert.run('codex', 'thread-wrong-provider', native('conv-unmapped'));
    db.close();

    const res = sweep(t.vaultRoot, { harness: 'antigravity', source });
    assert.equal(res.turns.imported, convs.length);
    assert.deepEqual(res.skipped, {});
    assert.deepEqual(res.origins, { person: convs.length - 1, unknown: 1 });

    const standaloneRes = sweep(t.vaultRoot, { harness: 'antigravity', source: standalone });
    assert.equal(standaloneRes.turns.imported, 1);
    assert.deepEqual(standaloneRes.origins, { person: 1 });

    const bySession = new Map(records(t.vaultRoot).map(rec => [rec.metadata.session_id, rec]));
    const threadTags = name => bySession.get(name).metadata.sources.filter(s => s.startsWith('t3-thread-id:'));

    assert.deepEqual(threadTags('conv-uuid'), [`t3-thread-id:${uuidTid}`]);
    assert.deepEqual(threadTags('conv-launch'), [`t3-thread-id:${launchTid}`]);
    assert.deepEqual(threadTags('conv-dup-same'), ['t3-thread-id:thread-dup-same']);
    assert.deepEqual(threadTags('conv-max-len'), [`t3-thread-id:${maxLenTid}`]);

    for (const omitted of [
      'conv-conflict',
      'conv-null-tid',
      'conv-blank-tid',
      'conv-partial-null',
      'conv-bad-newline',
      'conv-ls-tid',
      'conv-ps-tid',
      'conv-nul-tid',
      'conv-blob-tid',
      'conv-too-long',
      'conv-secret-tid',
      'conv-short-secret-tid',
      'conv-unmapped',
      'conv-standalone',
    ]) {
      assert.deepEqual(threadTags(omitted), [], `expected no t3-thread-id for ${omitted}`);
    }
    assert.ok(bySession.get('conv-unmapped').metadata.sources.includes('origin:unknown'));
    assert.equal(bySession.get('conv-standalone').metadata.sources.includes('origin:unknown'), false);
    assert.doesNotMatch(bySession.get('conv-secret-tid').raw, /fixture-not-real-1/);
    assert.doesNotMatch(bySession.get('conv-short-secret-tid').raw, /password=abcdef/);

    // If the mapped thread_id changes between discover() and confirm(), omit t3-thread-id rather than guessing.
    const driftData = path.join(t.base, 't3-drift');
    const driftSource = path.join(driftData, 'providers', 'antigravity');
    const driftState = path.join(driftData, 'statev2.sqlite');
    addConv(driftSource, 'conv-drift');
    const driftDb = new DatabaseSync(driftState);
    driftDb.exec('CREATE TABLE orchestration_v2_projection_subagents (child_thread_id TEXT)');
    driftDb.exec('CREATE TABLE orchestration_v2_projection_provider_threads (provider TEXT, thread_id TEXT, payload_json TEXT)');
    driftDb.prepare('INSERT INTO orchestration_v2_projection_provider_threads VALUES (?, ?, ?)')
      .run('antigravity', 'thread-before', native('conv-drift'));
    driftDb.close();

    let reads = 0;
    let pending = false;
    DatabaseSync.prototype.prepare = function (sql) {
      if (sql.includes('orchestration_v2_projection_provider_threads')) pending = ++reads === 1;
      return prepare.call(this, sql);
    };
    DatabaseSync.prototype.close = function () {
      close.call(this);
      if (!pending) return;
      pending = false;
      const writer = new DatabaseSync(driftState);
      prepare.call(writer, 'UPDATE orchestration_v2_projection_provider_threads SET thread_id = ?').run('thread-after');
      close.call(writer);
    };
    const driftRes = sweep(t.vaultRoot, { harness: 'antigravity', source: driftSource });
    Object.assign(DatabaseSync.prototype, { close, prepare });
    assert.equal(reads, 2);
    assert.deepEqual(driftRes.origins, { person: 1 });
    assert.equal(driftRes.turns.imported, 1);
    const driftRec = records(t.vaultRoot).find(rec => rec.metadata.session_id === 'conv-drift');
    assert.ok(driftRec);
    assert.equal(driftRec.metadata.sources.some(s => s.startsWith('t3-thread-id:')), false);
    assert.equal(driftRec.metadata.sources.includes('origin:unknown'), false);
  } finally {
    Object.assign(DatabaseSync.prototype, { close, prepare });
    t.done();
  }
});
