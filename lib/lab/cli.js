'use strict';

const { inspectTarget, openShell, checkLab } = require('./container');
const { formatTerminalReport } = require('./report');
const { sanitizeForAgentJson } = require('./scanner');

const USAGE = `00system lab: disposable quarantine inspection room (100% deterministic, zero API keys)

Commands:
  00system lab inspect <git-url|dir|zip|tar.gz> [--json] [--no-container]
  00system lab shell   <git-url|dir|zip|tar.gz> [--net]
  00system lab check

The shell is offline by default. --net gives programs in the shell network access.
`;

const ALLOWED_FLAGS = {
  inspect: new Set(['--help', '-h', '--json', '--no-container']),
  shell: new Set(['--help', '-h', '--net']),
  check: new Set(['--help', '-h']),
};

function parseLabArgs(args, action) {
  const flags = Object.create(null);
  const positionals = [];
  const allowed = Object.hasOwn(ALLOWED_FLAGS, action) ? ALLOWED_FLAGS[action] : null;
  if (!allowed) {
    if (args.includes('--help') || args.includes('-h')) {
      flags.help = true;
      return { flags, positionals };
    }
    throw new Error(`Unknown lab command: ${action}. Run \`00system lab --help\`.`);
  }
  for (const token of args) {
    if (token === '--help' || token === '-h') flags.help = true;
    else if (token.startsWith('--')) {
      if (!allowed.has(token)) throw new Error(`Unknown option for \`00system lab ${action}\`: ${token}`);
      if (token === '--json') flags.json = true;
      else if (token === '--no-container') flags.noContainer = true;
      else if (token === '--net') flags.net = true;
    } else positionals.push(token);
  }
  return { flags, positionals };
}

async function main(args) {
  if (!args.length || args[0] === '--help' || args[0] === '-h') {
    process.stdout.write(USAGE);
    return;
  }
  const [action, ...rest] = args;
  const { flags, positionals } = parseLabArgs(rest, action);
  if (flags.help) {
    process.stdout.write(USAGE);
    return;
  }

  if (action === 'check') {
    process.stdout.write(JSON.stringify(checkLab(), null, 2) + '\n');
    return;
  }

  if (action === 'inspect') {
    const target = positionals[0];
    if (!target) throw new Error('Specify a git URL, local directory, or archive to inspect.');
    const report = await inspectTarget(target, { noContainer: Boolean(flags.noContainer) });
    if (flags.json) {
      process.stdout.write(JSON.stringify(sanitizeForAgentJson(report), null, 2) + '\n');
    } else {
      process.stdout.write(formatTerminalReport(report));
    }
    if (report.verdict === 'HIGH_RISK') process.exitCode = 2;
    return;
  }

  if (action === 'shell') {
    const target = positionals[0];
    if (!target) throw new Error('Specify a git URL, local directory, or archive for the sandbox shell.');
    const res = await openShell(target, { net: Boolean(flags.net) });
    if (!res.volume_removed) {
      process.stderr.write('00system lab error: failed to confirm removal of ephemeral container volume.\n');
      process.exitCode = res.exit_code || 1;
      return;
    }
    if (res.exit_code) process.exitCode = res.exit_code;
    return;
  }

  throw new Error(`Unknown lab command: ${action}. Run \`00system lab --help\`.`);
}

module.exports = { main };
