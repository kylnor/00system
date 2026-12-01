'use strict';

// PreToolUse hook for shell commands. It reads the command an agent is about to
// run, counts pushes and review dispatches, and exits 2 to block the ones over
// the cap. It pattern-matches shell text, so it is a speed bump for a looping
// agent, not a security boundary.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { VaultError } = require('../vault/schema');
const { recordRounds } = require('./guard');
const { codingSettings } = require('./settings');
const { isOwnEntry } = require('./entry');

const MAX_INPUT = 1024 * 1024;
const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash']);
const LAUNCHERS = new Set(['node', 'nodejs', 'bun', 'npx', 'bunx', 'pnpm', 'npm', 'yarn']);
// These take a shell string with `-c`; node's `-c` only checks syntax.
const CALL_LAUNCHERS = new Set(['npx', 'npm', 'pnpm', 'yarn', 'bunx']);
const PREFIXES = new Set(['sudo', 'env', 'command', 'nohup', 'time', 'nice', 'exec', 'builtin']);
const KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', '!', '{']);
const DEFAULT_BRANCHES = new Set(['main', 'master', 'trunk']);
const REVIEW_COMMENT = /@(codex|claude)\s+review\b/i;

// Split shell text into simple commands (lists of words). Quotes are honored;
// comments, redirections, and heredoc bodies are dropped.
function splitCommands(source) {
  const commands = [];
  let words = [];
  let word = null;
  let quote = null;
  let dropNext = false;
  let heredocs = [];

  const endWord = () => {
    if (word === null) return;
    if (dropNext) dropNext = false;
    else words.push(word);
    word = null;
  };
  const endCommand = () => {
    endWord();
    dropNext = false;
    if (words.length) commands.push(words);
    words = [];
  };

  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i];
    if (quote) {
      if (ch === quote) quote = null;
      else if (ch === '\\' && quote === '"' && '"\\$`\n'.includes(source[i + 1] || ' ')) {
        i += 1;
        if (source[i] !== '\n') word += source[i];
      } else word += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      word ??= '';
    } else if (ch === '\\') {
      i += 1;
      if (source[i] !== undefined && source[i] !== '\n') word = (word ?? '') + source[i];
    } else if (ch === '#' && word === null) {
      while (i + 1 < source.length && source[i + 1] !== '\n') i += 1;
    } else if (ch === '<' && source[i + 1] === '<' && source[i + 2] !== '<') {
      const match = /^(-?)[ \t]*(['"]?)\\?([A-Za-z_][^\s;&|<>()'"]*)\2/.exec(source.slice(i + 2));
      endWord();
      if (match) {
        heredocs.push({ delimiter: match[3], stripTabs: match[1] === '-' });
        i += 1 + match[0].length;
      } else i += 1;
    } else if (ch === '<' || ch === '>' || (ch === '&' && source[i + 1] === '>')) {
      if (word !== null && /^[0-9]+$/.test(word)) word = null;
      else endWord();
      while (i + 1 < source.length && '<>&|'.includes(source[i + 1])) i += 1;
      dropNext = true;
    } else if (ch === '\n') {
      endCommand();
      for (const { delimiter, stripTabs } of heredocs) {
        while (i + 1 < source.length) {
          const next = source.indexOf('\n', i + 1);
          const stop = next === -1 ? source.length : next;
          let line = source.slice(i + 1, stop).replace(/\r$/, '');
          if (stripTabs) line = line.replace(/^\t+/, '');
          i = stop;
          if (line === delimiter) break;
        }
      }
      heredocs = [];
    } else if (ch === ' ' || ch === '\t' || ch === '\r') {
      endWord();
    } else if (';|&()`'.includes(ch)) {
      endCommand();
    } else {
      word = (word ?? '') + ch;
    }
  }
  endCommand();
  return commands;
}

function unwrap(words) {
  let i = 0;
  while (i < words.length) {
    const word = words[i];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(word) || KEYWORDS.has(word)) {
      i += 1;
    } else if (PREFIXES.has(word)) {
      i += 1;
      while (words[i]?.startsWith('-')) i += 1;
    } else if (word === 'timeout') {
      i += 1;
      while (words[i]?.startsWith('-')) i += 1;
      i += 1;
    } else break;
  }
  return words.slice(i);
}

function programName(word) {
  return path.basename(String(word || '')).replace(/\.(exe|cmd)$/i, '');
}

function resolveDir(cwd, target) {
  if (!target || target === '-' || target.includes('$')) return cwd;
  return path.resolve(cwd, target.replace(/^~(?=\/|$)/, os.homedir()));
}

function git(cwd, args) {
  try {
    return execFileSync('git', ['-C', cwd, ...args], {
      encoding: 'utf8',
      timeout: 3000,
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return null;
  }
}

function slugFromUrl(url) {
  const parts = String(url)
    .replace(/\/+$/, '')
    .replace(/\.git$/, '')
    .replace(/^[a-z+]+:\/\/[^/]*\//i, '')
    .replace(/^[^/]*:/, '')
    .split('/')
    .filter(Boolean);
  return parts.slice(-2).join('/');
}

const looksLikeUrl = value => /[/:]/.test(value);

// `owner/repo` from the named remote or URL, else origin, else the first remote,
// else the main checkout's folder name.
function repoName(cwd, target = null) {
  let remote = null;
  if (target) {
    remote = git(cwd, ['remote', 'get-url', '--push', target]) ?? (looksLikeUrl(target) ? target : null);
  }
  remote ??= git(cwd, ['remote', 'get-url', 'origin'])
    ?? git(cwd, ['remote', 'get-url', (git(cwd, ['remote']) || '').split('\n')[0] || 'origin']);
  let name = remote ? slugFromUrl(remote) : '';
  if (!name) {
    const common = git(cwd, ['rev-parse', '--git-common-dir']);
    if (common === null) return null;
    name = path.basename(path.dirname(path.resolve(cwd, common)));
  }
  return name.replace(/[^A-Za-z0-9._/-]+/g, '-').slice(-120);
}

function currentBranch(cwd) {
  return git(cwd, ['symbolic-ref', '--quiet', '--short', 'HEAD']) || 'HEAD';
}

function isDefaultBranch(cwd, branch) {
  if (DEFAULT_BRANCHES.has(branch)) return true;
  const head = git(cwd, ['symbolic-ref', '--quiet', '--short', 'refs/remotes/origin/HEAD']);
  return head === `origin/${branch}`;
}

// The remote a bare `git push` would use.
function defaultRemote(cwd) {
  const branch = currentBranch(cwd);
  for (const key of [`branch.${branch}.pushRemote`, 'remote.pushDefault', `branch.${branch}.remote`]) {
    const value = git(cwd, ['config', '--get', key]);
    if (value && value !== '.') return value;
  }
  return null;
}

// Local branches matching `source` (a ref with at most one `*`), mapped to the
// names they would get on the remote. Branches the remote already has are left out.
function expandBranches(cwd, remote, source, destination, onlyExisting = false) {
  const listing = git(cwd, ['for-each-ref', '--format=%(refname) %(objectname)', 'refs/heads', 'refs/remotes']);
  const shas = new Map((listing || '').split('\n').filter(Boolean).map(line => line.split(' ')));
  const full = ref => (ref.startsWith('refs/') ? ref : `refs/heads/${ref}`);
  const [head, tail = ''] = full(source).split('*');
  const found = [];
  for (const [ref, sha] of shas) {
    if (!ref.startsWith('refs/heads/') || !ref.startsWith(head) || !ref.endsWith(tail)) continue;
    const middle = ref.slice(head.length, ref.length - tail.length);
    const target = full(destination).replace('*', () => middle);
    if (!target.startsWith('refs/heads/')) continue;
    const branch = target.slice('refs/heads/'.length);
    const tracked = shas.get(`refs/remotes/${remote}/${branch}`);
    if (tracked === sha || (onlyExisting && !tracked)) continue;
    found.push(branch);
  }
  return found;
}

function branchRefs(cwd, branches, kind, remote = null) {
  const repo = repoName(cwd, remote);
  if (!repo) return [];
  return branches
    .filter(branch => !isDefaultBranch(cwd, branch))
    .map(branch => ({ ref: `${repo}@${branch}`.slice(0, 200), kind }));
}

// The branches a push with no refspec, and no configured one, would update.
function bareBranches(cwd, remote) {
  const mode = git(cwd, ['config', '--get', 'push.default']);
  const current = currentBranch(cwd);
  if (mode === 'nothing') return [];
  if (mode === 'matching') return expandBranches(cwd, remote, 'refs/heads/*', 'refs/heads/*', true);
  if (mode === 'upstream' || mode === 'tracking') {
    const merge = git(cwd, ['config', '--get', `branch.${current}.merge`]);
    if (merge?.startsWith('refs/heads/')) return [merge.slice('refs/heads/'.length)];
  }
  return [current];
}

// Returns the arguments after any leading flags, skipping the values of `valueFlags`.
function afterFlags(args, valueFlags) {
  let i = 0;
  while (i < args.length && args[i].startsWith('-')) i += valueFlags.has(args[i]) ? 2 : 1;
  return args.slice(i);
}

function gitActions(args, cwd) {
  let dir = cwd;
  let i = 0;
  const globalValues = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--config-env']);
  while (i < args.length && args[i].startsWith('-')) {
    if (args[i] === '-C') dir = resolveDir(dir, args[i + 1]);
    i += globalValues.has(args[i]) ? 2 : 1;
  }
  if (args[i] !== 'push') return [];

  const valueFlags = new Set(['-o', '--push-option', '--repo', '--receive-pack', '--exec']);
  const positionals = [];
  let everyBranch = false;
  let tagsOnly = false;
  let repoFlag = null;
  for (let j = i + 1; j < args.length; j += 1) {
    const arg = args[j];
    if (!arg.startsWith('-')) positionals.push(arg);
    else if (arg.startsWith('-o')) j += arg === '-o' ? 1 : 0;
    else if (['--dry-run', '--delete', '--help'].includes(arg) || /^-[a-zA-Z]*[ndh]/.test(arg)) return [];
    else if (['--all', '--mirror', '--branches'].includes(arg)) everyBranch = true;
    else if (arg === '--tags') tagsOnly = true;
    else if (arg === '--repo') repoFlag = args[++j] ?? null;
    else if (arg.startsWith('--repo=')) repoFlag = arg.slice('--repo='.length);
    else if (valueFlags.has(arg)) j += 1;
  }

  const remote = positionals[0] ?? repoFlag ?? defaultRemote(dir);
  const tracking = remote || 'origin';
  let refspecs = positionals.slice(1);
  const bare = !refspecs.length && !tagsOnly;
  if (everyBranch || (bare && git(dir, ['config', '--bool', '--get', `remote.${tracking}.mirror`]) === 'true')) {
    return branchRefs(dir, expandBranches(dir, tracking, 'refs/heads/*', 'refs/heads/*'), 'push', remote);
  }
  if (bare) {
    refspecs = (git(dir, ['config', '--get-all', `remote.${tracking}.push`]) || '').split('\n').filter(Boolean);
    if (!refspecs.length) return branchRefs(dir, bareBranches(dir, tracking), 'push', remote);
  }

  const branches = [];
  for (let j = 0; j < refspecs.length; j += 1) {
    if (refspecs[j] === 'tag') {
      j += 1;
      continue;
    }
    const spec = refspecs[j].replace(/^\+/, '');
    if (spec === ':') {
      branches.push(...expandBranches(dir, tracking, 'refs/heads/*', 'refs/heads/*', true));
      continue;
    }
    if (spec.startsWith(':') || spec.startsWith('^')) continue;
    if (spec.includes('*')) {
      const [source, destination = source] = spec.split(':');
      branches.push(...expandBranches(dir, tracking, source, destination));
      continue;
    }
    let branch = spec.includes(':') ? spec.slice(spec.indexOf(':') + 1) : spec;
    if (!branch || branch.startsWith('refs/tags/')) continue;
    if (branch === 'HEAD' || branch === '@') branch = currentBranch(dir);
    branch = branch.replace(/^refs\/heads\//, '');
    const isTag = git(dir, ['rev-parse', '--verify', '--quiet', `refs/tags/${branch}`]) !== null
      && git(dir, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}`]) === null;
    if (!isTag) branches.push(branch);
  }
  return branchRefs(dir, branches, 'push', remote);
}

function codexActions(args, cwd) {
  if (args.includes('--help') || args.includes('-h')) return [];
  const valueFlags = new Set(['-c', '--config', '-m', '--model', '-p', '--profile', '-s', '--sandbox', '-C', '--cd']);
  let rest = afterFlags(args, valueFlags);
  if (rest[0] === 'exec' || rest[0] === 'e') rest = afterFlags(rest.slice(1), valueFlags);
  if (rest[0] !== 'review') return [];
  const cdAt = args.findIndex(arg => arg === '-C' || arg === '--cd');
  const dir = cdAt >= 0 ? resolveDir(cwd, args[cdAt + 1]) : cwd;
  return branchRefs(dir, [currentBranch(dir)], 'review');
}

// Null when the body cannot be read from a file, for example `--body-file -`.
function readCommentFile(cwd, file) {
  if (!file || file === '-' || file.startsWith('/dev/')) return null;
  try {
    const target = resolveDir(cwd, file);
    const stat = fs.statSync(target);
    return stat.isFile() && stat.size <= 64 * 1024 ? fs.readFileSync(target, 'utf8') : null;
  } catch {
    return null;
  }
}

// The command text plus the contents of every readable file it names. Used when the
// body is not on the command line: stdin, a variable, or a file the same command
// may rewrite before gh reads it. Counting one too many is the safe direction.
function commandText(cwd, source) {
  const named = new Set(source.match(/[^\s;&|<>()`'"=$]+/g) || []);
  for (const match of source.matchAll(/"([^"]*)"|'([^']*)'/g)) named.add(match[1] ?? match[2]);
  const contents = [...named].slice(0, 200).map(name => readCommentFile(cwd, name) ?? '');
  return [source, ...contents].join(' ');
}

// `gh pr comment` (or `gh pr review`) that asks a bot reviewer for another pass.
function ghActions(args, cwd, source) {
  if (args[0] !== 'pr' || !['comment', 'review'].includes(args[1])) return [];
  let repo = null;
  let target = null;
  let body = '';
  for (let i = 2; i < args.length; i += 1) {
    const arg = args[i];
    let [flag, inline] = [arg, null];
    if (arg.startsWith('--') && arg.includes('=')) {
      [flag, inline] = [arg.slice(0, arg.indexOf('=')), arg.slice(arg.indexOf('=') + 1)];
    } else if (/^-[bFR]./.test(arg)) {
      [flag, inline] = [arg.slice(0, 2), arg.slice(2).replace(/^=/, '')];
    }
    const value = () => inline ?? args[++i] ?? '';
    if (flag === '-b' || flag === '--body') {
      const text = value();
      body += ` ${text}${/[$`]/.test(text) ? ` ${commandText(cwd, source)}` : ''}`;
    } else if (flag === '-F' || flag === '--body-file') {
      body += ` ${readCommentFile(cwd, value()) ?? ''} ${commandText(cwd, source)}`;
    } else if (flag === '-R' || flag === '--repo') repo = slugFromUrl(value());
    else if (!arg.startsWith('-')) target ??= arg;
  }
  if (!REVIEW_COMMENT.test(body)) return [];

  const url = /([^/]+\/[^/]+)\/pull\/([0-9]+)/.exec(target || '');
  if (url) return [{ ref: `${url[1]}#${url[2]}`, kind: 'review' }];
  const name = repo || repoName(cwd);
  if (!name) return [];
  if (/^#?[0-9]+$/.test(target || '')) return [{ ref: `${name}#${target.replace('#', '')}`, kind: 'review' }];
  return [{ ref: `${name}@${target || currentBranch(cwd)}`.slice(0, 200), kind: 'review' }];
}

function isSelf(word, dir, launched) {
  const text = String(word || '');
  const name = path.basename(text);
  if (name.replace(/@[^@]*$/, '').replace(/\.(cmd|exe|js)$/i, '') === '00system') return true;
  if (name === 'index.js' && text.includes('00system')) return true;
  if (text.startsWith('-') || (!launched && !text.includes('/'))) return false;
  // A relative script, such as `node index.js` or `node .` inside a checkout.
  const script = resolveDir(dir, text);
  return [script, `${script}.js`, path.join(script, 'index.js')].some(isOwnEntry);
}

// Commands that would lift or remove the breaker are a human's to run.
function guardedCommand(args) {
  const rest = [...args];
  if (rest[0] === 'zero') rest.shift();
  const [group, action] = rest;
  // Only a plain help request is exempt. After a value flag, `-h` is just that value.
  if (['--help', '-h'].includes(rest.at(-1)) && rest.slice(0, -1).every(word => !word.startsWith('-'))) return null;
  const dryRun = rest.some((word, at) => word === '--dry-run' && !['--root', '--synth', '--voice'].includes(rest[at - 1]));
  if (group === 'guard' && action === 'reset') return '00system guard reset';
  if (group === 'coding' && (action === 'enable' || action === 'disable')) return `00system coding ${action}`;
  if ((group === 'memory' || group === 'vault') && (action === 'connect' || action === 'disconnect')) {
    return dryRun ? null : `00system ${group} ${action}`;
  }
  // Setup can switch vaults, change the cap, or turn guardrails off.
  if (group === 'setup' || group === 'start') return `00system ${group}`;
  return null;
}

// After a launcher, any later word may be the script it runs (launcher flags can
// take values), so each candidate is tried.
function humanOnly(words, dir) {
  const launched = LAUNCHERS.has(programName(words[0]));
  const last = launched ? words.length : 1;
  for (let i = launched ? 1 : 0; i < last; i += 1) {
    if (!isSelf(words[i], dir, launched)) continue;
    const blocked = guardedCommand(words.slice(i + 1));
    if (blocked) return blocked;
  }
  return null;
}

function analyze(command, cwd, depth = 0) {
  const found = { actions: [], forbidden: [] };
  const source = Array.isArray(command) ? command.join(' ') : String(command);
  const commands = Array.isArray(command) ? [command.map(String)] : splitCommands(source);
  let dir = cwd;
  const nested = script => {
    const inner = analyze(script, dir, depth + 1);
    found.actions.push(...inner.actions);
    found.forbidden.push(...inner.forbidden);
  };
  for (const raw of commands) {
    const words = unwrap(raw);
    if (!words.length) continue;
    const program = programName(words[0]);
    const args = words.slice(1);
    if (program === 'cd' || program === 'pushd') {
      dir = resolveDir(dir, args.find(arg => !arg.startsWith('-')) ?? os.homedir());
      continue;
    }
    if (SHELLS.has(program)) {
      const flagAt = args.findIndex(arg => /^-[a-z]*c[a-z]*$/.test(arg));
      if (flagAt >= 0 && args[flagAt + 1] !== undefined && depth < 3) nested(args[flagAt + 1]);
      continue;
    }
    if (CALL_LAUNCHERS.has(program) && depth < 3) {
      args.forEach((arg, at) => {
        if (arg.startsWith('--call=')) nested(arg.slice('--call='.length));
        else if ((arg === '-c' || arg === '--call') && args[at + 1] !== undefined) nested(args[at + 1]);
      });
    }
    const blocked = humanOnly(words, dir);
    if (blocked) found.forbidden.push(blocked);
    else if (program === 'git') found.actions.push(...gitActions(args, dir));
    else if (program === 'codex') found.actions.push(...codexActions(args, dir));
    else if (program === 'gh') found.actions.push(...ghActions(args, dir, source));
  }
  return found;
}

// Exit codes follow the Claude Code and Codex hook contract: 0 allows, 2 blocks
// and shows stderr to the agent, anything else reports a problem without blocking.
function evaluateHook(rootInput, raw) {
  const root = path.resolve(rootInput);
  let input = null;
  try {
    input = JSON.parse(raw);
  } catch {
    return { code: 1, message: '00system guard: could not read the hook input; this command was not counted.' };
  }
  const command = input?.tool_input?.command;
  if (typeof command !== 'string' && !Array.isArray(command)) return { code: 0 };
  if (codingSettings(root)?.enabled === false) return { code: 0 };

  const cwd = [input.tool_input.workdir, input.cwd].find(value => typeof value === 'string') || process.cwd();
  const { actions, forbidden } = analyze(command, cwd);
  if (forbidden.length) {
    return {
      code: 2,
      message: `00system guard: only a human may run \`${forbidden[0]}\`. This command was not run. Report to the human instead.`,
    };
  }
  if (!actions.length) return { code: 0 };
  if (!fs.existsSync(path.join(root, 'vault.json'))) {
    return { code: 1, message: `00system guard: no vault at ${root}; this command was not counted.` };
  }
  try {
    const outcome = recordRounds(root, actions);
    if (outcome.allowed) return { code: 0 };
    return { code: 2, message: `${outcome.message}\nThis command was not run.` };
  } catch (error) {
    // A breaker that cannot count must not wave the command through.
    const detail = error instanceof VaultError ? error.message : 'unexpected error';
    return { code: 2, message: `00system guard: could not record this round (${detail}). This command was not run. Tell the human.` };
  }
}

function readStdin() {
  const chunks = [];
  const buffer = Buffer.alloc(64 * 1024);
  let total = 0;
  while (total <= MAX_INPUT) {
    let read = 0;
    try {
      read = fs.readSync(0, buffer, 0, buffer.length, null);
    } catch (error) {
      if (error.code === 'EAGAIN') continue;
      if (error.code === 'EOF') break;
      throw error;
    }
    if (!read) break;
    total += read;
    chunks.push(Buffer.from(buffer.subarray(0, read)));
  }
  return total > MAX_INPUT ? '' : Buffer.concat(chunks).toString('utf8');
}

function runHook(root) {
  const result = evaluateHook(root, readStdin());
  if (result.message) process.stderr.write(`${result.message}\n`);
  process.exitCode = result.code;
}

module.exports = { splitCommands, analyze, evaluateHook, runHook };
