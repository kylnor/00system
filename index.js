#!/usr/bin/env node
'use strict';

// Check Node version BEFORE loading any module that may touch node:sqlite.
const [major, minor] = process.versions.node.split('.').map(Number);
// Official Node 22 builds gained FTS5 in 22.16. Node 23 never shipped it.
if (major < 22 || (major === 22 && minor < 16) || major === 23) {
  process.stderr.write(
    `00system requires Node.js 22.16+ on 22.x or Node.js 24+ with SQLite FTS5 (found ${process.versions.node}). ` +
    'Upgrade Node or pass the full path to a supported Node binary.\n',
  );
  process.exit(1);
}

// Keep CLI output clean on Node 22 where built-in node:sqlite still emits ExperimentalWarning.
const originalEmitWarning = process.emitWarning.bind(process);
process.emitWarning = (warning, ...rest) => {
  const type = typeof rest[0] === 'string'
    ? rest[0]
    : (rest[0] && typeof rest[0] === 'object' ? rest[0].type : warning?.name);
  const message = typeof warning === 'string' ? warning : String(warning?.message || '');
  if (type === 'ExperimentalWarning' && /SQLite/i.test(message)) {
    return;
  }
  return originalEmitWarning(warning, ...rest);
};

const { version } = require('./package.json');

const TOP_USAGE = `00system v${version} - Local Markdown memory vault, Zero housekeeper & quarantine lab

Usage:
  00system setup                         Set up memory and connect the AI apps on this computer (alias: start)
  00system fix                           Find problems, repair the safe ones and explain the rest
  00system setup --advanced              Choose the vault folder, voice, backups and connections yourself
  00system status [--json]               Check memory, configuration, prior rounds and optional backup
  00system init [--root <path>] [--synth <name>] [--owner <name>] [--voice <preset>] [--strict] [--force]
  00system voices <list|show|apply>      Browse or apply optional voice presets for crew/<synth>/voice.md
  00system memory <command> [options]    Local Markdown vault & MCP server (alias: vault)
  00system gateway <command> [options]   Read-only remote MCP gateway
  00system zero   <command> [options]    Household manager, daily rounds, doctor & OS schedule
  00system lab    <command> [options]    Disposable offline quarantine lab
  00system map    <command> [options]    Deterministic codebase ground-truth & knowledge graph

Run \`00system memory --help\`, \`00system zero --help\`, \`00system lab --help\`, or \`00system map --help\` for subcommands.
`;

function requirePosix(feature, args) {
  if (args.length && !args.includes('--help') && !args.includes('-h')) {
    require('./lib/platform').assertNotNativeWindows(feature);
  }
}

async function run() {
  const [command, ...args] = process.argv.slice(2);
  if (!command) {
    const { resolveVaultRoot } = require('./lib/config');
    const configured = resolveVaultRoot();
    if (!configured && process.stdin.isTTY && process.stdout.isTTY) {
      const { main } = require('./lib/zero/cli');
      await main(['setup']);
      return;
    }
    process.stdout.write(TOP_USAGE);
    if (configured && process.stdout.isTTY) {
      process.stdout.write(`\nConfigured vault: ${configured}\nRun \`00system fix\` if something is not working.\n`);
    }
    return;
  }
  if (command === '--help' || command === '-h') {
    process.stdout.write(TOP_USAGE);
    return;
  }
  if (command === '--version' || command === '-v') {
    process.stdout.write(`${version}\n`);
    return;
  }
  if (command === 'status') {
    require('./lib/status').main(args);
    return;
  }
  if (command === 'setup' || command === 'start') {
    const { main } = require('./lib/zero/cli');
    await main(['setup', ...args]);
    return;
  }
  if (command === 'fix') {
    const { main } = require('./lib/zero/cli');
    await main(['fix', ...args]);
    return;
  }
  if (command === 'voices') {
    const { main } = require('./lib/zero/cli');
    await main(['voices', ...args]);
    return;
  }
  if (command === 'init') {
    const { main } = require('./lib/vault/cli');
    await main(['init', ...args]);
    return;
  }
  if (command === 'memory' || command === 'vault') {
    const { main } = require('./lib/vault/cli');
    await main(args);
    return;
  }
  if (command === 'gateway') {
    requirePosix('The remote gateway', args);
    const { main } = require('./lib/gateway/cli');
    await main(args);
    return;
  }
  if (command === 'zero') {
    const { main } = require('./lib/zero/cli');
    await main(args);
    return;
  }
  if (command === 'lab') {
    requirePosix('The quarantine lab', args);
    const { main } = require('./lib/lab/cli');
    await main(args);
    return;
  }
  if (command === 'map') {
    const { main } = require('./lib/map/cli');
    await main(args);
    return;
  }
  process.stderr.write(`Unknown command: ${command}. Run \`00system --help\`.\n`);
  process.exitCode = 1;
}

run().catch(error => {
  const { publicError } = require('./lib/vault/cli');
  process.stderr.write(`00system: ${publicError(error)}\n`);
  process.exitCode = 1;
});
