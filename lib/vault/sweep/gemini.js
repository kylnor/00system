'use strict';

// Gemini CLI session logs: <source>/<project>/chats/session-*.jsonl
//
// Line 1 is a header ({ sessionId, kind, ... }). Later lines are messages
// ({ id, timestamp, type: user|gemini|info|error, content }), or edits to the list:
// a message id written again replaces the earlier copy, { "$set": { messages } } replaces the
// whole list, and { "$rewindTo": id } drops that message and everything after it.
// Sub-agent runs live beside the session in chats/<sessionId>/*.jsonl with kind "subagent".
//
// Final answer marker: the log has no explicit one. A reply is the last model message of a turn,
// and only when it has text and no tool calls. Text that rides along with tool calls is narration,
// whether the calls sit in `toolCalls` or as `functionCall` parts of the content. A model message
// that holds a tool call or a tool result is tool work, with or without text, and whatever was
// said before it was not the final reply. Text that an `error` message follows is not a final
// reply either: the turn broke after it.
//
// A row that could not be read leaves the turn it fell in undecided (see `gap`).
//
// The parser keeps no message text, only the handles the core hands back for it, and those only
// for the messages that can be a prompt or a reply.

const fs = require('node:fs');
const path = require('node:path');

function defaultSources(home) {
  return [path.join(home, '.gemini', 'tmp')];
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
        if (depth < 5) walk(full, depth + 1);
      } else if (entry.isFile() && entry.name.endsWith('.jsonl')) {
        const parent = path.basename(dir);
        const grandparent = path.basename(path.dirname(dir));
        const inChats = parent === 'chats';
        if (!inChats && grandparent !== 'chats' && dir !== sourceDir) continue;
        found.push({ file: full, subagent: grandparent === 'chats' });
      }
    }
  };
  walk(sourceDir, 0);
  return found;
}

const USER = 1;
const MODEL = 2;
const WORK = 3;
const QUIET = 4;
const GAP = Object.freeze({ gap: true });

const QUIET_TYPES = new Set(['info', 'warning']);

function createParser(info, tools) {
  let header = null;
  let messages = [];
  let positions = new Map();

  const slim = message => {
    const content = message.content;
    let text = '';
    let tool = false;
    let call = Array.isArray(message.toolCalls) && message.toolCalls.length > 0;
    if (typeof content === 'string') {
      text = content;
    } else if (Array.isArray(content)) {
      const parts = [];
      for (const part of content) {
        if (!part || typeof part !== 'object') continue;
        if (part.functionResponse || part.functionCall) tool = true;
        if (part.functionCall) call = true;
        // Only plain typed text. Thoughts, tool calls, tool results and inline data are dropped.
        if (typeof part.text === 'string' && part.thought !== true && !part.functionResponse && !part.functionCall) {
          parts.push(part.text);
        }
      }
      text = parts.join('\n');
    }
    const id = String(message.id);
    if (message.type === 'user') {
      // A tool result: the turn is working again.
      if (tool && !text.trim()) return { id, kind: WORK };
      return { id, kind: USER, timestamp: message.timestamp, text: tools.prompt(text) };
    }
    if (message.type === 'gemini') {
      if (call || tool || !text.trim()) return { id, kind: call || tool ? WORK : QUIET };
      return { id, kind: MODEL, text: tools.reply(text) };
    }
    // `info` and `warning` are bookkeeping rows and say nothing about the turn.
    // Anything else, `error` first of all, means it broke.
    return { id, kind: QUIET_TYPES.has(message.type) ? QUIET : WORK };
  };

  const add = raw => {
    if (!raw || typeof raw !== 'object' || typeof raw.type !== 'string' || raw.id === undefined || raw.id === null) return;
    const message = slim(raw);
    const at = positions.get(message.id);
    if (at !== undefined) {
      messages[at] = message;
    } else {
      positions.set(message.id, messages.length);
      messages.push(message);
    }
  };

  const parser = {
    subagent: false,
    // A row was there and could not be read. It keeps its place in the list, so the turn it fell
    // in is known when the turns are put together.
    gap() {
      messages.push(GAP);
    },
    push(obj) {
      if (Object.hasOwn(obj, '$set')) {
        const set = obj.$set;
        if (set && Array.isArray(set.messages)) {
          messages = [];
          positions = new Map();
          for (const raw of set.messages) add(raw);
        }
        return;
      }
      if (Object.hasOwn(obj, '$rewindTo')) {
        const at = positions.get(String(obj.$rewindTo));
        if (at !== undefined) {
          messages.length = at;
          positions = new Map();
          messages.forEach((message, index) => {
            if (message !== GAP) positions.set(message.id, index);
          });
        }
        return;
      }
      if (!header && typeof obj.sessionId === 'string' && obj.type === undefined) {
        header = obj;
        if (typeof obj.kind === 'string' && obj.kind !== 'main') parser.subagent = true;
        return;
      }
      add(obj);
    },
    finish() {
      const turns = [];
      let current = null;
      // A gap before any turn belongs to the turn that opens next.
      let early = false;
      for (const message of messages) {
        if (message === GAP) {
          if (current) current.indeterminate = true;
          else early = true;
        } else if (message.kind === USER) {
          current = { turnId: message.id, eventAt: message.timestamp, prompts: [message.text], reply: null };
          if (early) current.indeterminate = true;
          early = false;
          turns.push(current);
        } else if (!current) {
          continue;
        } else if (message.kind === WORK) {
          // Tool work or an error: nothing said before it was final.
          current.reply = null;
        } else if (message.kind === MODEL) {
          if (!message.text.empty) current.reply = message.text;
        }
      }
      return { sessionId: header ? header.sessionId : null, subagent: parser.subagent, turns };
    },
  };
  return parser;
}

module.exports = { name: 'gemini', harness: 'gemini', defaultSources, discover, createParser };
