'use strict';

const { VaultError } = require('../vault/schema');
const { resolveVaultRoot } = require('../config');
const {
  listVoices,
  showVoice,
  applyVoice,
  formatVoiceCatalogText,
} = require('./voices');

const USAGE = `00system zero: household manager, onboarding, daily rounds, voices, and diagnostics (zero-token local checks)

Commands:
  00system setup [--name <name>] [--capture|--no-capture] [--root <path>] [--connect <list|skip>] [--no-schedule] [--json]
                                                                 Set up memory and connect the AI apps on this computer. Asks two questions; --name with --capture or --no-capture asks none
  00system setup --advanced                                      Choose the vault folder, voice, backups, connections and schedule yourself
  00system setup --yes [--owner <name>] [--synth <name>] [--voice <id>] [--backup <dir|skip>] [--connect <list|skip>] [--capture|--no-capture] [--schedule] [--json]
                                                                 Scripted setup. Connects and schedules only what you list
  00system fix [--root <path>] [--json]                          Find problems, repair the safe ones and explain the rest
  00system zero [--root <path>] [--text] [request...]            Print a clean-window handoff prompt for Zero
  00system zero orient [--root <path>]                           Load the registered Zero identity and vault context
  00system zero init [--root <path>] [--force]                   Add crew/zero/{soul,voice}.md and register caller
  00system zero rounds [--root <path>] [--accept-baseline] [--notify] [--backup <dir>] [--max-backup-age <days>] [--quiet]
                                                                 Run zero-token drift check (exit 0 clean, 2 drift, 1 error)
  00system zero doctor [--root <path>] [--fix-safe] [--backup <dir>]
                                                                 Check vault health, rounds, Zero setup, and harnesses
  00system zero schedule <on|off|status> [--root <path>] [--time 08:00] [--notify] [--dry-run]
                                                                 Manage the daily OS timer for rounds
  00system zero connect local [--root <path>] [--harnesses <list>] [--caller <name>] [--capture] [--dry-run] [--text]
                                                                 Connect local CLI harnesses to the vault
  00system zero connect ssh <user@host> --remote-root <path> [--mode always|prompt] [--caller <name>] [--identity <path>] [--harnesses <list>] [--dry-run] [--text]
                                                                 Verify SSH MCP handshake and connect this machine to a remote vault
  00system zero connect web <claude|chatgpt|gemini> [--host <domain>] [--redirect-uri <https-uri>] [--receipt <path>] [--token-env <path>] [--dry-run] [--text]
                                                                 Verify remote gateway & connect Claude.ai, ChatGPT, or Gemini Web
  00system voices list [--group <group>] [--text]                List optional voice presets (or alias: \`00system zero voices ...\`)
  00system voices show <id> [--text]                             Inspect an optional voice template
  00system voices apply <id> [--root <path>] [--synth <name>] [--force]
                                                                 Apply an optional voice template to crew/<synth>/voice.md

Default vault resolution: --root > ZEROSYSTEM_VAULT > ~/.config/00system/config.json
`;

const ALLOWED_FLAGS = {
  orient: { bool: new Set(['help']), value: new Set(['root']) },
  init: { bool: new Set(['help', 'force']), value: new Set(['root']) },
  rounds: { bool: new Set(['help', 'accept-baseline', 'notify', 'quiet']), value: new Set(['root', 'backup', 'max-backup-age']) },
  doctor: { bool: new Set(['help', 'fix-safe']), value: new Set(['root', 'backup']) },
  schedule: { bool: new Set(['help', 'notify', 'dry-run']), value: new Set(['root', 'time']) },
  connect_local: {
    bool: new Set(['help', 'capture', 'force', 'dry-run', 'text']),
    value: new Set(['root', 'harnesses', 'caller']),
  },
  connect_ssh: {
    bool: new Set(['help', 'force', 'dry-run', 'text']),
    value: new Set(['root', 'remote-root', 'mode', 'caller', 'identity', 'harnesses', 'remote-node', 'remote-index', 'shell-rc']),
  },
  connect_web: {
    bool: new Set(['help', 'dry-run', 'text']),
    value: new Set(['host', 'access-team', 'email', 'redirect-uri', 'receipt', 'token-env']),
  },
  voices: { bool: new Set(['help', 'text', 'force']), value: new Set(['root', 'synth', 'group']) },
  setup: {
    bool: new Set(['help', 'yes', 'json', 'force', 'no-schedule', 'schedule', 'no-notify', 'capture', 'no-capture', 'advanced']),
    value: new Set(['root', 'name', 'owner', 'synth', 'voice', 'backup', 'connect', 'time']),
  },
  fix: { bool: new Set(['help', 'json']), value: new Set(['root']) },
  prompt: { bool: new Set(['help', 'text']), value: new Set(['root']) },
};

function parseFlags(args, action) {
  const flags = Object.create(null);
  const positionals = [];
  const spec = ALLOWED_FLAGS[action] || ALLOWED_FLAGS.prompt;
  let literalOnly = false;
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (literalOnly) {
      positionals.push(token);
      continue;
    }
    if (token === '--') {
      literalOnly = true;
      continue;
    }
    if (token === '--help' || token === '-h') {
      flags.help = true;
    } else if (token.startsWith('--')) {
      const key = token.slice(2);
      if (spec.bool.has(key)) {
        flags[key] = true;
      } else if (spec.value.has(key)) {
        if (i + 1 >= args.length) throw new VaultError(`Missing value for --${key}.`);
        const nextToken = args[i + 1];
        if (nextToken === '--' || (nextToken.startsWith('--') && (spec.bool.has(nextToken.slice(2)) || spec.value.has(nextToken.slice(2)) || nextToken === '--help'))) {
          throw new VaultError(`Missing value for --${key}.`);
        }
        flags[key] = args[++i];
      } else {
        throw new VaultError(`Unknown option for \`00system zero ${action}\`: --${key}.`);
      }
    } else {
      positionals.push(token);
    }
  }
  return { flags, positionals };
}

function requireRoot(explicitRoot) {
  const resolved = resolveVaultRoot(explicitRoot);
  if (!resolved) {
    throw new VaultError('No vault configured. Run `00system init` or pass `--root /path/to/vault`.');
  }
  return resolved;
}

async function main(args) {
  const subcommands = new Set(['init', 'orient', 'rounds', 'doctor', 'schedule', 'connect', 'voices', 'setup', 'fix', 'prompt']);
  const first = args[0];
  const hasSubcommand = first && subcommands.has(first);
  const action = hasSubcommand ? first : 'prompt';
  const rest = hasSubcommand ? args.slice(1) : args;

  if (action === 'connect') {
    const sub = rest[0];
    if (!sub || sub === '--help' || sub === '-h') {
      if (!sub) {
        throw new VaultError('Specify a connect target: `00system zero connect <local|ssh|web> ...`.');
      }
      process.stdout.write(USAGE);
      return;
    }
    if (!['local', 'ssh', 'web'].includes(sub)) {
      throw new VaultError(`Unknown connect target '${sub}'. Use local, ssh, or web.`);
    }
    const { flags: cFlags, positionals: cPos } = parseFlags(rest.slice(1), `connect_${sub}`);
    if (cFlags.help) {
      process.stdout.write(USAGE);
      return;
    }
    const {
      connectLocal,
      connectSsh,
      connectWeb,
      formatConnectText,
    } = require('./connect');
    let result;
    if (sub === 'local') {
      if (cPos.length > 0) {
        throw new VaultError(`Unexpected argument for \`00system zero connect local\`: ${cPos[0]}.`);
      }
      result = connectLocal(requireRoot(cFlags.root), {
        harnesses: cFlags.harnesses ?? null,
        caller: cFlags.caller || null,
        capture: Boolean(cFlags.capture),
        force: Boolean(cFlags.force),
        dryRun: Boolean(cFlags['dry-run']),
      });
    } else if (sub === 'ssh') {
      if (cPos.length !== 1) {
        throw new VaultError('Specify exactly one remote SSH host: `00system zero connect ssh <user@host> --remote-root <path>`.');
      }
      result = connectSsh(cPos[0], {
        remoteRoot: cFlags['remote-root'] || cFlags.root || null,
        mode: cFlags.mode || 'always',
        caller: cFlags.caller || null,
        identity: cFlags.identity || null,
        harnesses: cFlags.harnesses ?? null,
        remoteNode: cFlags['remote-node'] || undefined,
        remoteIndex: cFlags['remote-index'] || undefined,
        shellRc: cFlags['shell-rc'] ?? null,
        force: Boolean(cFlags.force),
        dryRun: Boolean(cFlags['dry-run']),
      });
    } else {
      if (cPos.length !== 1) {
        throw new VaultError('Specify exactly one web client: `00system zero connect web <claude|chatgpt|gemini>`.');
      }
      result = await connectWeb(cPos[0], {
        host: cFlags.host || null,
        accessTeam: cFlags['access-team'] || null,
        email: cFlags.email || null,
        redirectUri: cFlags['redirect-uri'] || null,
        receiptPath: cFlags.receipt || null,
        tokenEnvPath: cFlags['token-env'] || null,
        dryRun: Boolean(cFlags['dry-run']),
      });
    }
    if (cFlags.text) {
      process.stdout.write(formatConnectText(result));
    } else {
      process.stdout.write(JSON.stringify(result) + '\n');
    }
    return;
  }

  const { flags, positionals } = parseFlags(rest, action);

  if (flags.help) {
    process.stdout.write(USAGE);
    return;
  }

  if (action === 'setup') {
    if (flags.schedule && flags['no-schedule']) {
      throw new VaultError('Cannot combine `--schedule` and `--no-schedule`.');
    }
    const { runSetupWizard } = require('./setup');
    if (flags.capture && flags['no-capture']) {
      throw new VaultError('Cannot combine `--capture` and `--no-capture`.');
    }
    const easy = !flags.advanced && (flags.name !== undefined || !flags.yes);
    if (easy) {
      const { runEasySetup } = require('./easy-setup');
      const result = await runEasySetup({
        name: flags.name,
        capture: flags.capture ? true : flags['no-capture'] ? false : undefined,
        json: Boolean(flags.json),
        yes: Boolean(flags.yes),
        setup: {
          force: Boolean(flags.force),
          root: flags.root || null,
          owner: flags.owner || null,
          synth: flags.synth || null,
          voice: flags.voice || null,
          backup: flags.backup ?? null,
          connect: flags.connect ?? null,
          schedule: !flags['no-schedule'],
          scheduleTime: flags.time || '08:00',
          notify: !flags['no-notify'],
        },
      });
      if (result.state !== 'completed') process.exitCode = 1;
      return;
    }
    const scheduleOpt = flags['no-schedule'] ? false : (flags.schedule ? true : undefined);
    const result = await runSetupWizard({
      yes: Boolean(flags.yes),
      json: Boolean(flags.json),
      force: Boolean(flags.force),
      root: flags.root || null,
      owner: flags.owner || null,
      synth: flags.synth || null,
      voice: flags.voice || null,
      backup: flags.backup !== undefined ? flags.backup : null,
      capture: Boolean(flags.capture),
      noCapture: Boolean(flags['no-capture']),
      connect: flags.connect !== undefined ? flags.connect : null,
      schedule: scheduleOpt,
      scheduleTime: flags.time || '08:00',
      notify: !flags['no-notify'],
    });
    if (result?.state === 'partial') {
      process.exitCode = 1;
    }
    return;
  }

  if (action === 'fix') {
    const { runFix } = require('./fix');
    const result = await runFix({ root: flags.root || null, json: Boolean(flags.json) });
    if (result.state !== 'working') process.exitCode = 1;
    return;
  }

  if (action === 'orient') {
    const { createVault } = require('../vault/store');
    const result = createVault(requireRoot(flags.root), 'zero').orient();
    process.stdout.write(JSON.stringify(result) + '\n');
    return;
  }

  if (action === 'voices') {
    const sub = positionals[0] || 'list';
    if (sub === 'list') {
      const listing = listVoices({ group: flags.group });
      if (flags.text) {
        process.stdout.write(formatVoiceCatalogText(listing));
      } else {
        process.stdout.write(JSON.stringify(listing) + '\n');
      }
      return;
    }
    if (sub === 'show') {
      const id = positionals[1];
      if (!id) throw new VaultError('Specify a voice preset id: `00system voices show <id>`.');
      const result = showVoice(id);
      if (flags.text) {
        process.stdout.write(result.content);
      } else {
        process.stdout.write(JSON.stringify(result) + '\n');
      }
      return;
    }
    if (sub === 'apply') {
      const id = positionals[1];
      if (!id) throw new VaultError('Specify a voice preset id: `00system voices apply <id> [--synth <name>]`.');
      const result = applyVoice(requireRoot(flags.root), id, {
        synth: flags.synth,
        force: Boolean(flags.force),
      });
      process.stdout.write(JSON.stringify(result) + '\n');
      return;
    }
    throw new VaultError(`Unknown voices action '${sub}'. Use list, show, or apply.`);
  }

  if (action === 'init') {
    const { initZero } = require('./rounds');
    const result = initZero(requireRoot(flags.root), { force: Boolean(flags.force) });
    process.stdout.write(JSON.stringify(result) + '\n');
    return;
  }

  if (action === 'rounds') {
    const { runRounds } = require('./rounds');
    let maxBackupAgeDays = 7;
    if (flags['max-backup-age'] !== undefined) {
      const parsed = Number(flags['max-backup-age']);
      if (!Number.isFinite(parsed) || parsed <= 0) {
        throw new VaultError('`--max-backup-age` must be a positive number of days.');
      }
      maxBackupAgeDays = parsed;
    }
    const result = runRounds(requireRoot(flags.root), {
      acceptBaseline: Boolean(flags['accept-baseline']),
      notify: Boolean(flags.notify),
      backupDir: flags.backup,
      maxBackupAgeDays,
    });
    if (!(flags.quiet && result.state === 'clean')) {
      process.stdout.write(JSON.stringify(result) + '\n');
    }
    if (result.state === 'drift') {
      process.exitCode = 2;
    }
    return;
  }

  if (action === 'doctor') {
    const { runDoctor } = require('./rounds');
    const result = runDoctor(requireRoot(flags.root), {
      fixSafe: Boolean(flags['fix-safe']),
      backupDir: flags.backup,
    });
    process.stdout.write(JSON.stringify(result) + '\n');
    if (result.state !== 'healthy') {
      process.exitCode = 1;
    }
    return;
  }

  if (action === 'schedule') {
    const { scheduleRounds } = require('./rounds');
    const mode = positionals[0];
    if (!mode || !['on', 'off', 'status'].includes(mode)) {
      throw new VaultError('Specify a schedule action: `00system zero schedule <on|off|status>`.');
    }
    const result = scheduleRounds(requireRoot(flags.root), mode, {
      time: flags.time || '08:00',
      notify: Boolean(flags.notify),
      dryRun: Boolean(flags['dry-run']),
    });
    process.stdout.write(JSON.stringify(result) + '\n');
    if ((mode === 'on' && result.state === 'files_written_only') || result.state === 'scheduler_error') {
      process.exitCode = 1;
    }
    return;
  }

  // Default: `00system zero [request...]` or `00system zero prompt [request...]`
  const { buildHandoff } = require('./rounds');
  const result = buildHandoff(requireRoot(flags.root), positionals.join(' '));
  if (flags.text) {
    process.stdout.write(result.prompt + '\n');
  } else {
    process.stdout.write(JSON.stringify(result) + '\n');
  }
}

module.exports = { main };
