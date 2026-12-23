'use strict';

const { inspectTarget, openShell, checkLab } = require('./container');
const { formatTerminalReport } = require('./report');
const { sanitizeForAgentJson, escapeTerminalText, verdictExitCode } = require('./scanner');
const { isValidReceipt } = require('./identity');

const USAGE = `00system lab: disposable quarantine inspection room (100% deterministic, zero API keys)

Commands:
  00system lab inspect <git-url|dir|zip|tar.gz> [--json] [--no-container]
  00system lab shell   <git-url|dir|zip|tar.gz> [--net]
  00system lab shell   <git-url|dir|zip|tar.gz> --expect <receipt>
  00system lab check

Inspect exit codes:
  0  CLEAN (complete coverage, eligible for verified offline Lab use)
  1  operational error or malformed input
  2  HIGH_RISK
  3  CAUTION (complete coverage, medium findings)
  4  INCOMPLETE (coverage gaps or scan limits hit)

Shell:
  Default shell is unverified and offline (--net enables network access).
  --expect <receipt> verifies a fresh isolated complete CLEAN scan on the exact staged volume (cannot combine with --net).
`;

const ALLOWED_FLAGS = {
  inspect: new Set(['--help', '-h', '--json', '--no-container']),
  shell: new Set(['--help', '-h', '--net', '--expect']),
  check: new Set(['--help', '-h']),
};

function formatSafeOption(token) {
  return escapeTerminalText(String(token).slice(0, 64));
}

function parseLabArgs(args, action) {
  const flags = Object.create(null);
  const seen = new Set();
  const positionals = [];
  const allowed = Object.hasOwn(ALLOWED_FLAGS, action) ? ALLOWED_FLAGS[action] : null;
  if (!allowed) {
    if (args.length === 1 && (args[0] === '--help' || args[0] === '-h')) {
      flags.help = true;
      return { flags, positionals };
    }
    throw new Error(`Unknown lab command: ${formatSafeOption(action)}. Run \`00system lab --help\`.`);
  }

  let endOfOptions = false;
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (endOfOptions) {
      positionals.push(token);
      continue;
    }
    if (token === '--') {
      endOfOptions = true;
      continue;
    }
    if (token === '--help' || token === '-h') {
      if (seen.has('--help')) throw new Error('Duplicate option: --help');
      seen.add('--help');
      flags.help = true;
      continue;
    }
    if (token === '--expect' || token.startsWith('--expect=')) {
      if (!allowed.has('--expect')) {
        throw new Error(`Unknown option for \`00system lab ${action}\`: --expect`);
      }
      if (seen.has('--expect')) {
        throw new Error('Duplicate option: --expect');
      }
      seen.add('--expect');
      let val;
      if (token.startsWith('--expect=')) {
        val = token.slice('--expect='.length);
      } else {
        if (i + 1 >= args.length) {
          throw new Error('Missing value for --expect.');
        }
        val = args[++i];
        if (val.startsWith('-')) {
          throw new Error('Missing value for --expect.');
        }
      }
      if (!val) {
        throw new Error('Missing value for --expect.');
      }
      if (!isValidReceipt(val)) {
        throw new Error('Invalid receipt format for --expect. Expected labv1:sha256:<64-hex>.');
      }
      flags.expect = val;
      continue;
    }
    if (token.startsWith('-')) {
      if (!allowed.has(token)) {
        throw new Error(`Unknown option for \`00system lab ${action}\`: ${formatSafeOption(token)}`);
      }
      if (seen.has(token)) {
        throw new Error(`Duplicate option: ${token}`);
      }
      seen.add(token);
      if (token === '--json') flags.json = true;
      else if (token === '--no-container') flags.noContainer = true;
      else if (token === '--net') flags.net = true;
      continue;
    }
    positionals.push(token);
  }

  if (flags.expect && flags.net) {
    throw new Error('Cannot combine --expect with --net. Verified shells must stay offline.');
  }

  return { flags, positionals };
}

async function main(args) {
  if (!args.length || args[0] === '--help' || args[0] === '-h') {
    if (args.length > 1) {
      throw new Error('Unexpected arguments after --help. Run `00system lab --help`.');
    }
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
    if (positionals.length > 0) {
      throw new Error('`00system lab check` takes no positional arguments.');
    }
    process.stdout.write(JSON.stringify(checkLab(), null, 2) + '\n');
    return;
  }

  if (action === 'inspect') {
    if (positionals.length === 0 || !positionals[0]) {
      throw new Error('Specify a git URL, local directory, or archive to inspect.');
    }
    if (positionals.length > 1) {
      throw new Error('Too many arguments for `00system lab inspect`. Specify exactly one target.');
    }
    const target = positionals[0];
    const report = await inspectTarget(target, { noContainer: Boolean(flags.noContainer) });
    if (flags.json) {
      process.stdout.write(JSON.stringify(sanitizeForAgentJson(report), null, 2) + '\n');
    } else {
      process.stdout.write(formatTerminalReport(report));
    }
    const code = verdictExitCode(report.verdict);
    if (code !== 0) process.exitCode = code;
    return;
  }

  if (action === 'shell') {
    if (positionals.length === 0 || !positionals[0]) {
      throw new Error('Specify a git URL, local directory, or archive for the sandbox shell.');
    }
    if (positionals.length > 1) {
      throw new Error('Too many arguments for `00system lab shell`. Specify exactly one target.');
    }
    const target = positionals[0];
    const res = await openShell(target, {
      net: Boolean(flags.net),
      expect: flags.expect ?? null,
    });
    if (res.state === 'refused') {
      if (res.reason === 'receipt_unavailable') {
        process.stderr.write(
          `00system lab shell [VERIFICATION FAILED]: canonical content identity/receipt unavailable (${res.verdict}, coverage_complete=${Boolean(res.coverage_complete)}). Refusing to open shell.\n`,
        );
      } else if (res.reason === 'receipt_mismatch') {
        process.stderr.write(
          '00system lab shell [VERIFICATION FAILED]: target identity does not match expected receipt. Refusing to open shell.\n',
        );
      } else {
        process.stderr.write(
          `00system lab shell [VERIFICATION FAILED]: fresh isolated scan returned ${res.verdict} (coverage_complete=${Boolean(res.coverage_complete)}). Refusing to open shell.\n`,
        );
      }
      process.exitCode = res.exit_code || 1;
      return;
    }
    if (!res.volume_removed) {
      process.stderr.write('00system lab error: failed to confirm removal of ephemeral container volume.\n');
      process.exitCode = res.exit_code || 1;
      return;
    }
    if (res.exit_code) process.exitCode = res.exit_code;
    return;
  }

  throw new Error(`Unknown lab command: ${formatSafeOption(action)}. Run \`00system lab --help\`.`);
}

module.exports = { main, parseLabArgs };
