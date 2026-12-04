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
// and only when it has text and no tool calls. Text that rides along with tool calls is narration.
//
// The parser keeps no message text, only the handles the core hands back for it.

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

function createParser(info, tools) {
  let header = null;
  let messages = [];
  let positions = new Map();

  const slim = message => {
    const content = message.content;
    let text = '';
    let tool = false;
    if (typeof content === 'string') {
      text = content;
    } else if (Array.isArray(content)) {
      const parts = [];
      for (const part of content) {
        if (!part || typeof part !== 'object') continue;
        if (part.functionResponse || part.functionCall) tool = true;
        // Only plain typed text. Thoughts, tool calls, tool results and inline data are dropped.
        if (typeof part.text === 'string' && part.thought !== true && !part.functionResponse && !part.functionCall) {
          parts.push(part.text);
        }
      }
      text = parts.join('\n');
    }
    const user = message.type === 'user';
    const model = message.type === 'gemini';
    return {
      id: String(message.id),
      type: message.type,
      timestamp: message.timestamp,
      text: user ? tools.prompt(text) : model ? tools.reply(text) : null,
      toolResult: tool && !text.trim(),
      toolCalls: Array.isArray(message.toolCalls) && message.toolCalls.length > 0,
    };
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
          positions = new Map(messages.map((message, index) => [message.id, index]));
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
      for (const message of messages) {
        if (message.type === 'user' && !message.toolResult) {
          current = { turnId: message.id, eventAt: message.timestamp, prompts: [message.text], reply: null };
          turns.push(current);
        } else if (!current) {
          continue;
        } else if (message.type === 'user') {
          // A tool result: the turn is working again, so nothing said before it was final.
          current.reply = null;
        } else if (message.type === 'gemini') {
          if (message.toolCalls) current.reply = null;
          else if (!message.text.empty) current.reply = message.text;
        }
      }
      return { sessionId: header ? header.sessionId : null, subagent: parser.subagent, turns };
    },
  };
  return parser;
}

module.exports = { name: 'gemini', harness: 'gemini', defaultSources, discover, createParser };
