'use strict';

// Codex session logs: <source>/YYYY/MM/DD/rollout-*.jsonl
//
// Each line is { timestamp, type, payload }. `session_meta` names the session and says whether a
// sub-agent started it. A turn runs from the `task_started` event to the `task_complete` event
// with the same turn_id.
//
// Prompt: the `user_message` events of the turn that hold something typed, or else the user
// items Codex labels `user.text`. Unlabeled user items are instructions Codex injected, never
// something the person typed.
//
// Final answer marker: `task_complete`. The reply is the last thing the assistant said in the
// turn, and only when no work follows it. Once reasoning, a tool call or a tool result follows the
// last assistant message, the turn has no final reply. `commentary` is never a reply. The last
// message counts when its phase is `final_answer`, or when the completion's `last_agent_message`
// is that same message. `last_agent_message` stands in on its own only when the log holds no
// assistant message for the turn at all. A turn that ends in `turn_aborted`, or never ends, has no
// final reply.
//
// `thread_rolled_back` takes back the last `num_turns` turns that had a prompt. Those turns are
// marked and the sweep does not import them. This is best effort: a rollback row that cannot be
// read takes nothing back, so a turn that was said and later rolled back can be imported.

const fs = require('node:fs');
const path = require('node:path');

const MAX_PROMPT_PARTS = 8;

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

// Typed text items of one message. With `kinds`, only the items labelled as typed by the person.
function textOf(content, wantedType, kinds) {
  if (!Array.isArray(content)) return kinds ? '' : typeof content === 'string' ? content : '';
  const parts = [];
  content.forEach((item, index) => {
    if (!item || typeof item !== 'object' || item.type !== wantedType || typeof item.text !== 'string') return;
    if (kinds && kinds[index] !== 'user.text') return;
    parts.push(item.text);
  });
  return parts.join('\n');
}

function createParser(info, tools) {
  let sessionId = null;
  let currentId = null;
  // A row that could not be read while no turn was open belongs to the turn that opens next.
  let early = false;
  const turns = new Map();

  const turnFor = id => {
    const key = String(id);
    if (!turns.has(key)) {
      turns.set(key, {
        turnId: key, startedAt: null, typed: [], labelled: [], spoke: false, said: null, phase: null, last: null,
        dirty: false, complete: false, aborted: false, indeterminate: early, rolledBack: false,
      });
      early = false;
    }
    return turns.get(key);
  };

  const parser = {
    subagent: false,
    gap() {
      if (currentId) turnFor(currentId).indeterminate = true;
      else early = true;
    },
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
          if (!turn.startedAt) turn.startedAt = obj.timestamp;
        } else if (payload.type === 'user_message' && currentId && typeof payload.message === 'string') {
          if (!payload.message.trim()) return;
          const turn = turnFor(currentId);
          const text = tools.prompt(payload.message);
          if (turn.typed.length < MAX_PROMPT_PARTS) turn.typed.push({ text, at: obj.timestamp });
          // A part past the limit is not kept, but what it says about the others still counts.
          // So does an end that could be half of a tag: what it joins is no longer held.
          else if (text.opened || text.closed || text.head !== null || text.tail !== null) turn.typedTorn = true;
        } else if (payload.type === 'task_complete' || payload.type === 'turn_aborted') {
          const id = payload.turn_id || currentId;
          if (!id) return;
          const turn = turnFor(id);
          if (payload.type === 'turn_aborted') {
            turn.aborted = true;
          } else {
            turn.complete = true;
            if (typeof payload.last_agent_message === 'string' && payload.last_agent_message.trim()) {
              turn.last = tools.reply(payload.last_agent_message);
            }
          }
          if (String(id) === currentId) currentId = null;
        } else if (payload.type === 'thread_rolled_back') {
          // Without a usable count, the one turn a rollback always takes back.
          let left = Number.isInteger(payload.num_turns) && payload.num_turns > 0 ? payload.num_turns : 1;
          const list = [...turns.values()];
          for (let at = list.length - 1; at >= 0 && left > 0; at--) {
            const turn = list[at];
            if (turn.rolledBack || !(turn.typed.length || turn.labelled.length)) continue;
            turn.rolledBack = true;
            left--;
          }
        }
        return;
      }
      if (obj.type !== 'response_item') return;
      const passthrough = payload.internal_chat_message_metadata_passthrough;
      const meta = passthrough && typeof passthrough === 'object' ? passthrough : {};
      if (payload.type !== 'message') {
        // Reasoning, a tool call, a tool result: the turn went on working after whatever it last
        // said, so the completion does not close that as an answer.
        const id = meta.turn_id || currentId;
        const turn = id ? turns.get(String(id)) : null;
        if (turn && turn.spoke) turn.dirty = true;
        return;
      }
      {
        const id = meta.turn_id || currentId;
        if (!id) return;
        if (payload.role === 'user') {
          if (!Array.isArray(meta.content_item_kinds)) return;
          const raw = textOf(payload.content, 'input_text', meta.content_item_kinds);
          if (!raw.trim()) return;
          const turn = turnFor(id);
          const text = tools.prompt(raw);
          if (turn.labelled.length < MAX_PROMPT_PARTS) turn.labelled.push({ text, at: obj.timestamp });
          else if (text.opened || text.closed || text.head !== null || text.tail !== null) turn.labelledTorn = true;
        } else if (payload.role === 'assistant') {
          const raw = textOf(payload.content, 'output_text', null);
          const turn = turnFor(id);
          // Only the last thing said can be the answer. A row with no text to it, a refusal or
          // an empty part, is still the last thing said: it leaves the turn with no answer, and
          // the completion cannot bring an earlier one back.
          turn.spoke = true;
          turn.said = raw.trim() ? tools.reply(raw) : null;
          turn.phase = payload.phase;
          turn.dirty = false;
        }
      }
    },
    finish() {
      const list = [];
      for (const turn of turns.values()) {
        // An event that held only injected text is not what the person typed. The parts of one
        // prompt are read as one text: when a part is left with an opener or a closer of its own,
        // none of them stands, and the other view of the same prompt is not trusted in its place.
        const stand = (parts, torn) => {
          if (torn) return null;
          const all = parts.map(part => part.text);
          const kept = new Set(tools.typedParts(all));
          if (!kept.size && all.some(text => !text.empty || text.opened || text.closed)) return null;
          return parts.filter(part => kept.has(part.text));
        };
        const typed = stand(turn.typed, turn.typedTorn);
        const spoken = !typed ? [] : typed.length ? typed : stand(turn.labelled, turn.labelledTorn) || [];
        if (!spoken.length && !turn.complete && !turn.aborted) continue;
        let reply = null;
        if (turn.complete && !turn.aborted && !turn.dirty) {
          const last = turn.last && !turn.last.empty ? turn.last : null;
          if (!turn.spoke) reply = last;
          else if (!turn.said) reply = null;
          else if (turn.phase === 'final_answer') reply = turn.said;
          else if (turn.phase !== 'commentary' && last && last.digest === turn.said.digest) reply = last;
        }
        list.push({
          turnId: turn.turnId,
          // The prompt's own time when the log has one: a turn can start before it.
          eventAt: (spoken[0] && spoken[0].at) || turn.startedAt,
          prompts: spoken.map(part => part.text),
          reply,
          aborted: turn.aborted || turn.complete,
          indeterminate: turn.indeterminate,
          rolledBack: turn.rolledBack,
        });
      }
      return { sessionId, subagent: parser.subagent, turns: list };
    },
  };
  return parser;
}

module.exports = { name: 'codex', harness: 'codex', defaultSources, discover, createParser };
