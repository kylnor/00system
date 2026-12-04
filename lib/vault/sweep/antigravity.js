'use strict';

// Antigravity conversation transcripts:
//   <brain>/<conversation-id>/.system_generated/logs/transcript_full.jsonl
//
// One step per line: { step_index, type, status, created_at, content?, thinking?, tool_calls? }.
// A turn opens on a USER_INPUT step. Its reply is the last PLANNER_RESPONSE with text before the
// next USER_INPUT. Thinking, tool calls, tool output, system messages and checkpoints are read
// past and never kept. The sibling transcript.jsonl is the same stream with long fields cut, so
// it is ignored.
//
// Conversations a parent spawned natively are listed in the parent's
// .system_generated/subagents/*.json and are screened out as sub-agents.

const fs = require('node:fs');
const path = require('node:path');

const KEEP_CHARS = 200_000;
const TRANSCRIPT = path.join('.system_generated', 'logs', 'transcript_full.jsonl');
// Steps that say nothing about whether the turn is still working.
const PASSIVE = new Set(['SYSTEM_MESSAGE', 'CHECKPOINT', 'ERROR_MESSAGE']);

function defaultSources(home) {
  return [
    path.join(home, '.t3', 'userdata', 'providers', 'antigravity'),
    path.join(home, '.gemini', 'antigravity'),
  ];
}

function subdirs(dir) {
  try {
    return fs.readdirSync(dir, { withFileTypes: true })
      .filter(entry => entry.isDirectory())
      .map(entry => path.join(dir, entry.name))
      .sort();
  } catch {
    return [];
  }
}

function isBrain(dir) {
  return subdirs(dir).some(child => fs.existsSync(path.join(child, TRANSCRIPT)));
}

// Accept a brain directory, an install directory, or the directory that holds every install.
function brainDirs(sourceDir) {
  const candidates = [
    sourceDir,
    path.join(sourceDir, 'brain'),
    path.join(sourceDir, 'antigravity-acp', 'brain'),
    ...subdirs(sourceDir).flatMap(child => [path.join(child, 'antigravity-acp', 'brain'), path.join(child, 'brain')]),
  ];
  const seen = new Set();
  return candidates.filter(dir => {
    if (seen.has(dir)) return false;
    seen.add(dir);
    return isBrain(dir);
  });
}

function spawnedChildren(conversationDir) {
  const ids = [];
  const dir = path.join(conversationDir, '.system_generated', 'subagents');
  let names;
  try {
    names = fs.readdirSync(dir);
  } catch {
    return ids;
  }
  for (const name of names) {
    if (!name.endsWith('.json')) continue;
    try {
      const file = path.join(dir, name);
      if (fs.statSync(file).size > 1024 * 1024) continue;
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (parsed && typeof parsed.conversationId === 'string') ids.push(parsed.conversationId);
    } catch {
      // An unreadable descriptor only means that child cannot be recognized from it.
    }
  }
  return ids;
}

function discover(sourceDir) {
  const found = [];
  for (const brain of brainDirs(sourceDir)) {
    const conversations = subdirs(brain);
    const children = new Set(conversations.flatMap(spawnedChildren));
    for (const dir of conversations) {
      const file = path.join(dir, TRANSCRIPT);
      if (!fs.statSync(file, { throwIfNoEntry: false })?.isFile()) continue;
      const sessionId = path.basename(dir);
      found.push({ file, sessionId, subagent: children.has(sessionId) });
    }
  }
  return found;
}

function textOf(content) {
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content.map(part => (part && typeof part.text === 'string' ? part.text : '')).filter(Boolean).join('\n');
  }
  return '';
}

function typedRequest(content) {
  const text = textOf(content);
  const match = /<USER_REQUEST>([\s\S]*?)<\/USER_REQUEST>/.exec(text);
  return (match ? match[1] : text).slice(0, KEEP_CHARS);
}

function createParser(info) {
  const turns = [];
  let current = null;
  // True while the newest working step of the open turn is a finished, tool-free reply.
  let tailFinal = false;

  const parser = {
    subagent: Boolean(info && info.subagent),
    push(obj) {
      if (typeof obj.type !== 'string') return;
      if (obj.type === 'USER_INPUT') {
        if (current) current.complete = true;
        current = {
          turnId: `${obj.step_index}:${obj.created_at}`,
          eventAt: obj.created_at,
          prompt: typedRequest(obj.content),
          reply: '',
          complete: false,
        };
        turns.push(current);
        tailFinal = false;
        return;
      }
      if (!current || PASSIVE.has(obj.type)) return;
      if (obj.type === 'PLANNER_RESPONSE') {
        const text = textOf(obj.content);
        const calls = Array.isArray(obj.tool_calls) && obj.tool_calls.length > 0;
        if (text.trim()) current.reply = text.slice(0, KEEP_CHARS);
        tailFinal = Boolean(text.trim()) && !calls && obj.status === 'DONE';
        return;
      }
      tailFinal = false;
    },
    finish() {
      if (current) current.complete = tailFinal;
      return { sessionId: info ? info.sessionId : null, subagent: parser.subagent, turns };
    },
  };
  return parser;
}

module.exports = { name: 'antigravity', alias: 'antigravity', defaultSources, discover, createParser };
