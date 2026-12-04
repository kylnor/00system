'use strict';

// Codex session logs: <source>/YYYY/MM/DD/rollout-*.jsonl
//
// Each line is { timestamp, type, payload }. `session_meta` names the session and says whether a
// sub-agent started it. A turn runs from the `task_started` event to the `task_complete` event
// with the same turn_id; `task_complete` carries the final reply. The prompt is the user message
// of that turn, minus the instruction and environment items Codex injects beside it.

const fs = require('node:fs');
const path = require('node:path');

const KEEP_CHARS = 200_000;

function defaultSources(home) {
  return [path.join(home, '.codex', 'sessions')];
}

function discover(sourceDir) {
  const found = [];
  const walk = (dir, depth) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (depth < 4) walk(full, depth + 1);
      } else if (entry.isFile() && entry.name.endsWith('.jsonl')) {
        found.push({ file: full });
      }
    }
  };
  walk(sourceDir, 0);
  return found;
}

function textOf(content, wantedType, kinds) {
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return '';
  const parts = [];
  content.forEach((item, index) => {
    if (!item || typeof item !== 'object' || item.type !== wantedType || typeof item.text !== 'string') return;
    // When Codex labels the items, keep only what the person typed.
    if (kinds && typeof kinds[index] === 'string' && kinds[index] !== 'user.text') return;
    parts.push(item.text);
  });
  return parts.join('\n').slice(0, KEEP_CHARS);
}

function createParser() {
  let sessionId = null;
  let currentId = null;
  const turns = new Map();

  const turnFor = id => {
    const key = String(id);
    if (!turns.has(key)) {
      turns.set(key, { turnId: key, eventAt: null, prompt: '', reply: '', final: '', complete: false });
    }
    return turns.get(key);
  };

  const parser = {
    subagent: false,
    push(obj) {
      const payload = obj.payload && typeof obj.payload === 'object' ? obj.payload : null;
      if (!payload) return;
      if (obj.type === 'session_meta') {
        if (!sessionId) sessionId = payload.id || payload.session_id || null;
        const source = payload.source;
        if (payload.thread_source === 'subagent' ||
            (source && typeof source === 'object' && Object.hasOwn(source, 'subagent'))) {
          parser.subagent = true;
        }
        return;
      }
      if (obj.type === 'event_msg') {
        if (payload.type === 'task_started' && payload.turn_id) {
          currentId = String(payload.turn_id);
          const turn = turnFor(currentId);
          if (!turn.eventAt) turn.eventAt = obj.timestamp;
        } else if (payload.type === 'user_message' && currentId && typeof payload.message === 'string') {
          const turn = turnFor(currentId);
          if (!turn.prompt) turn.prompt = payload.message.slice(0, KEEP_CHARS);
          if (!turn.eventAt) turn.eventAt = obj.timestamp;
        } else if (payload.type === 'task_complete' || payload.type === 'turn_aborted') {
          const id = payload.turn_id || currentId;
          if (!id) return;
          const turn = turnFor(id);
          turn.complete = true;
          const last = typeof payload.last_agent_message === 'string' ? payload.last_agent_message : '';
          turn.reply = (last.trim() ? last : turn.final).slice(0, KEEP_CHARS);
          if (String(id) === currentId) currentId = null;
        }
        return;
      }
      if (obj.type === 'response_item' && payload.type === 'message') {
        const passthrough = payload.internal_chat_message_metadata_passthrough;
        const meta = passthrough && typeof passthrough === 'object' ? passthrough : {};
        const id = meta.turn_id || currentId;
        if (!id) return;
        if (payload.role === 'user') {
          const kinds = Array.isArray(meta.content_item_kinds) ? meta.content_item_kinds : null;
          const text = textOf(payload.content, 'input_text', kinds);
          if (!text.trim()) return;
          // Unlabeled injected items are stripped by the core, so every user item is kept here.
          const turn = turnFor(id);
          if (!turn.fromItems) {
            turn.fromItems = true;
            turn.prompt = text;
            turn.eventAt = obj.timestamp || turn.eventAt;
          } else if (turn.prompt.length < KEEP_CHARS) {
            turn.prompt = `${turn.prompt}\n\n${text}`.slice(0, KEEP_CHARS);
          }
        } else if (payload.role === 'assistant' && (payload.phase === 'final_answer' || payload.phase === undefined)) {
          const text = textOf(payload.content, 'output_text', null);
          if (text.trim()) turnFor(id).final = text;
        }
      }
    },
    finish() {
      const list = [...turns.values()].filter(turn => turn.prompt || turn.complete);
      for (const turn of list) {
        if (!turn.reply) turn.reply = turn.final;
        delete turn.final;
        delete turn.fromItems;
      }
      return { sessionId, subagent: parser.subagent, turns: list };
    },
  };
  return parser;
}

module.exports = { name: 'codex', harness: 'codex', defaultSources, discover, createParser };
