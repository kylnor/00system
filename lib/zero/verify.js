'use strict';

const fs = require('node:fs');
const { spawnSync } = require('node:child_process');
const TOML = require('smol-toml');
const { defaultHarnessPaths } = require('../vault/connect');

function readConfiguredServer(target) {
  const { configPath } = defaultHarnessPaths(target);
  const raw = fs.readFileSync(configPath, 'utf8');
  return target === 'codex' ? TOML.parse(raw).mcp_servers?.memory : JSON.parse(raw).mcpServers?.memory;
}

// Starts the memory server exactly as the app's own configuration describes and asks it for context.
// This proves the saved command works. It cannot prove that a running app has loaded it.
function verifyHarness(target, { server = null, timeout = 20_000 } = {}) {
  try {
    const entry = server || readConfiguredServer(target);
    if (!entry?.command) return { ok: false, error: 'No memory server is configured.' };
    const messages = [
      { id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: '00system-check', version: '1' } } },
      { method: 'notifications/initialized' },
      { id: 2, method: 'tools/call', params: { name: 'orient', arguments: {} } },
    ];
    const run = spawnSync(entry.command, entry.args || [], {
      input: messages.map(message => `${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`).join(''),
      encoding: 'utf8',
      env: { ...process.env, ...(entry.env || {}) },
      timeout,
      windowsHide: true,
    });
    if (run.error) return { ok: false, error: run.error.message };
    for (const line of (run.stdout || '').split('\n')) {
      if (!line.trim()) continue;
      let reply;
      try { reply = JSON.parse(line); } catch { continue; }
      if (reply.id !== 2) continue;
      if (reply.result && !reply.result.isError) return { ok: true };
      return { ok: false, error: reply.error?.message || reply.result?.content?.[0]?.text || 'Memory returned an error.' };
    }
    return { ok: false, error: (run.stderr || '').trim().split('\n').at(-1) || 'Memory did not answer.' };
  } catch (error) {
    return { ok: false, error: error.message };
  }
}

function configuredArg(target, flag) {
  try {
    const args = readConfiguredServer(target)?.args || [];
    const at = args.indexOf(flag);
    return at >= 0 ? args[at + 1] || null : null;
  } catch {
    return null;
  }
}

module.exports = { configuredArg, verifyHarness };
