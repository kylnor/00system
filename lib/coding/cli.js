'use strict';

const { VaultError } = require('../vault/schema');
const { resolveVaultRoot } = require('../config');
const { enableCoding, disableCoding, codingStatus } = require('./manage');
const { recordRound, checkRound, guardStatus, resetRef } = require('./guard');
const { runHook } = require('./hook');
const { DEFAULT_MAX_ROUNDS, MIN_ROUNDS, MAX_ROUNDS, parseMaxRounds } = require('./settings');

const USAGE = {
  coding: `00system coding: opt-in coding guardrails for AI agents that write code

Commands:
  00system coding enable [--root <path>] [--max-review-rounds <${MIN_ROUNDS}-${MAX_ROUNDS}>]
  00system coding disable [--root <path>]
  00system coding status [--root <path>]

Enable writes crew/coding.md and one managed block in crew/shared.md, and adds a
shell guard hook to connected Claude Code and Codex harnesses. The default cap is ${DEFAULT_MAX_ROUNDS} rounds.
`,
  guard: `00system guard: review-loop circuit breaker

Commands:
  00system guard record <ref> [--kind review|push] [--root <path>]   Count one round (default kind: review)
  00system guard check <ref> [--kind review|push] [--root <path>]    Read the count without changing it
  00system guard status [--root <path>]                             Tracked refs and tripped breakers
  00system guard reset <ref> [--root <path>]                        Human only: clear one counter

A ref names one pull request or branch, for example owner/repo@branch or owner/repo#12.
Exit code 2 means stop: the ref is over its cap.
`,
};

const ACTIONS = {
  coding: {
    enable: { value: ['root', 'max-review-rounds'], refs: 0 },
    disable: { value: ['root'], refs: 0 },
    status: { value: ['root'], refs: 0 },
  },
  guard: {
    record: { value: ['root', 'kind'], refs: 1 },
    check: { value: ['root', 'kind'], refs: 1 },
    status: { value: ['root'], refs: 0 },
    reset: { value: ['root'], refs: 1 },
    hook: { value: ['root'], refs: 0 },
  },
};

function parse(group, action, args) {
  const spec = ACTIONS[group][action];
  const flags = Object.create(null);
  const positionals = [];
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token === '--help' || token === '-h') {
      flags.help = true;
    } else if (token.startsWith('--')) {
      const key = token.slice(2);
      if (!spec.value.includes(key)) throw new VaultError(`Unknown option for \`00system ${group} ${action}\`: --${key}.`);
      if (i + 1 >= args.length) throw new VaultError(`Missing value for --${key}.`);
      flags[key] = args[++i];
    } else {
      positionals.push(token);
    }
  }
  if (!flags.help && positionals.length !== spec.refs) {
    throw new VaultError(spec.refs
      ? `\`00system ${group} ${action}\` takes exactly one <ref>.`
      : `Unexpected argument for \`00system ${group} ${action}\`: ${positionals[0]}.`);
  }
  return { flags, ref: positionals[0] };
}

function requireRoot(explicitRoot) {
  const resolved = resolveVaultRoot(explicitRoot);
  if (!resolved) throw new VaultError('No vault configured. Run `00system setup` or pass `--root /path/to/vault`.');
  return resolved;
}

function print(result) {
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
}

function printCounted(result) {
  print(result);
  if (!result.allowed) {
    process.stderr.write(`${result.message}\n`);
    process.exitCode = 2;
  }
}

async function main(group, args) {
  const [action, ...rest] = args;
  if (!action || action === '--help' || action === '-h') {
    process.stdout.write(USAGE[group]);
    return;
  }
  if (!Object.hasOwn(ACTIONS[group], action)) {
    throw new VaultError(`Unknown ${group} command: ${action}. Run \`00system ${group} --help\`.`);
  }
  const { flags, ref } = parse(group, action, rest);
  if (flags.help) {
    process.stdout.write(USAGE[group]);
    return;
  }

  if (group === 'guard' && action === 'hook') {
    // Installed hooks always pin their vault.
    if (!flags.root) throw new VaultError('`00system guard hook` requires --root.');
    runHook(requireRoot(flags.root));
    return;
  }

  const root = requireRoot(flags.root);
  const kind = flags.kind;

  if (group === 'coding') {
    if (action === 'enable') {
      const cap = flags['max-review-rounds'] === undefined ? undefined : parseMaxRounds(flags['max-review-rounds']);
      print(enableCoding(root, { maxReviewRounds: cap }));
    } else if (action === 'disable') {
      print(disableCoding(root));
    } else {
      print(codingStatus(root));
    }
    return;
  }

  if (action === 'record') printCounted(recordRound(root, ref, kind ?? 'review'));
  else if (action === 'check') printCounted(checkRound(root, ref, kind ?? null));
  else if (action === 'reset') print(resetRef(root, ref));
  else print(guardStatus(root));
}

module.exports = { main, USAGE };
