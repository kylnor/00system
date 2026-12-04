'use strict';

// Gemini CLI session logs: <source>/<project>/chats/session-*.jsonl
//
// Line 1 is a header ({ sessionId, kind, ... }). Later lines are messages
// ({ id, timestamp, type: user|gemini|info|error, content }), or edits to the list:
// a message id written again replaces the earlier copy, { "$set": { messages } } replaces the
// whole list, and { "$rewindTo": id } drops that message and everything after it.
// Sub-agent runs live beside the session in chats/<sessionId>/*.jsonl with kind "subagent".

const fs = require('node:fs');
const path = require('node:path');

const KEEP_CHARS = 200_000;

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

function slim(message) {
  const content = message.content;
  let text = '';
  let toolResult = false;
  if (typeof content === 'string') {
    text = content;
  } else if (Array.isArray(content)) {
    const parts = [];
    for (const part of content) {
      if (!part || typeof part !== 'object') continue;
      if (part.functionResponse || part.functionCall) toolResult = true;
      if (typeof part.text === 'string' && part.thought !== true) parts.push(part.text);
    }
    text = parts.join('\n');
  }
  return {
    id: String(message.id),
    type: message.type,
    timestamp: message.timestamp,
    text: text.slice(0, KEEP_CHARS),
    toolResult: toolResult && !text.trim(),
    toolCalls: Array.isArray(message.toolCalls) && message.toolCalls.length > 0,
  };
}

function createParser() {
  let header = null;
  let messages = [];

  const add = raw => {
    if (!raw || typeof raw !== 'object' || typeof raw.type !== 'string' || raw.id === undefined || raw.id === null) return;
    const message = slim(raw);
    const at = messages.findIndex(m => m.id === message.id);
    if (at >= 0) messages[at] = message;
    else messages.push(message);
  };

  const parser = {
    subagent: false,
    push(obj) {
      if (Object.hasOwn(obj, '$set')) {
        const set = obj.$set;
        if (set && Array.isArray(set.messages)) {
          messages = [];
          for (const raw of set.messages) add(raw);
        }
        return;
      }
      if (Object.hasOwn(obj, '$rewindTo')) {
        const at = messages.findIndex(m => m.id === String(obj.$rewindTo));
        if (at >= 0) messages.length = at;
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
      let lastSpoken = null;
      for (const message of messages) {
        if (message.type === 'user' && !message.toolResult) {
          current = { turnId: message.id, eventAt: message.timestamp, prompt: message.text, reply: '', complete: false };
          turns.push(current);
          lastSpoken = message;
        } else if (message.type === 'gemini') {
          if (current && message.text.trim()) current.reply = message.text;
          lastSpoken = message;
        } else if (message.type === 'user') {
          lastSpoken = message;
        }
      }
      if (current && lastSpoken && lastSpoken.type === 'gemini' && lastSpoken.text.trim() && !lastSpoken.toolCalls) {
        current.complete = true;
      }
      return { sessionId: header ? header.sessionId : null, subagent: parser.subagent, turns };
    },
  };
  return parser;
}

module.exports = { name: 'gemini', harness: 'gemini', defaultSources, discover, createParser };
