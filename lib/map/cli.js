'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { renameWithRetry } = require('../platform');
const { getGitMetadata, isEnvFile } = require('./git');
const {
  defaultOutDir,
  buildGraph,
  loadGraph,
  queryCallers,
  queryBlast,
  queryTable,
  queryStatus,
} = require('./graph');
const { renderGroundTruth } = require('./render');
const { loadActiveAtlasDecisions } = require('./atlas');

const USAGE = `00system map: deterministic, zero-LLM codebase ground-truth & knowledge-graph generator

Commands:
  00system map build [repoPath] [--out <dir>] [--vault <path>] [--project <slug>] [--json]
  00system map callers <file-or-symbol> [--repo <path>] [--out <dir>] [--json]
  00system map blast <file> [--repo <path>] [--out <dir>] [--depth <1-3>] [--json]
  00system map table <name> [--repo <path>] [--out <dir>] [--json]
  00system map status [repoPath] [--out <dir>] [--json]

Outputs (default: <repoRoot>/.00system/map/, recommended gitignored):
  GROUND_TRUTH.md   Compact, scannable ground-truth brief (~150-250 lines max)
  graph.json        Schema-versioned adjacency graph with file:line EXTRACTED edges

Exit codes for \`status\`:
  0  fresh (graph.json headSha matches current git HEAD)
  2  stale (HEAD moved since last build)
`;

const ALLOWED_FLAGS = {
  build: new Set(['--out', '--vault', '--project', '--json', '--help', '-h']),
  callers: new Set(['--repo', '--out', '--json', '--help', '-h']),
  blast: new Set(['--repo', '--out', '--depth', '--json', '--help', '-h']),
  table: new Set(['--repo', '--out', '--json', '--help', '-h']),
  status: new Set(['--out', '--json', '--help', '-h']),
};

const VALUE_FLAGS = new Set(['--out', '--vault', '--project', '--repo', '--depth']);

function parseMapArgs(args, action) {
  const flags = Object.create(null);
  const positionals = [];
  const allowed = Object.hasOwn(ALLOWED_FLAGS, action) ? ALLOWED_FLAGS[action] : null;
  if (!allowed) {
    if (args.includes('--help') || args.includes('-h')) {
      flags.help = true;
      return { flags, positionals };
    }
    throw new Error(`Unknown map command: ${action}. Run \`00system map --help\`.`);
  }

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === '--help' || token === '-h') {
      flags.help = true;
    } else if (token === '--json') {
      flags.json = true;
    } else if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      const key = eq === -1 ? token : token.slice(0, eq);
      if (!allowed.has(key)) {
        throw new Error(`Unknown option for \`00system map ${action}\`: ${key}`);
      }
      if (VALUE_FLAGS.has(key)) {
        let val;
        if (eq !== -1) {
          val = token.slice(eq + 1);
        } else {
          val = args[++i];
        }
        if (val === undefined || val === '') {
          throw new Error(`Option ${key} requires a value.`);
        }
        flags[key.slice(2)] = val;
      }
    } else {
      positionals.push(token);
    }
  }
  return { flags, positionals };
}

function assertSafeOutDir(outDir, repoRoot) {
  const resolvedOut = path.resolve(outDir);
  const existing = fs.lstatSync(resolvedOut, { throwIfNoEntry: false });
  if (existing && (existing.isSymbolicLink() || !existing.isDirectory())) {
    throw new Error(`Refused symlink or non-directory output path: ${resolvedOut}`);
  }
  // If outDir is under repoRoot (e.g. default .00system/map), ensure no relative component is a symlink.
  const rel = path.relative(repoRoot, resolvedOut);
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    let cur = repoRoot;
    for (const part of rel.split(path.sep).filter(Boolean)) {
      cur = path.join(cur, part);
      const st = fs.lstatSync(cur, { throwIfNoEntry: false });
      if (!st) break;
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(`Refused symlink in output path: ${cur}`);
      }
    }
  }
}

function writeOutputAtomic(outDir, filename, content) {
  const target = path.join(outDir, filename);
  const existing = fs.lstatSync(target, { throwIfNoEntry: false });
  if (existing && (existing.isSymbolicLink() || !existing.isFile())) {
    throw new Error(`Refused to overwrite symlink or non-regular file: ${target}`);
  }
  const tmp = path.join(outDir, `.${filename}.${randomUUID()}.tmp`);
  try {
    const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
    try {
      fs.writeFileSync(fd, content, 'utf8');
    } finally {
      fs.closeSync(fd);
    }
    renameWithRetry(tmp, target);
  } finally {
    fs.rmSync(tmp, { force: true });
  }
  return target;
}

function resolveGraphPath(repoArg, outArg) {
  if (outArg) {
    const resolved = path.resolve(outArg);
    if (isEnvFile(resolved)) {
      throw new Error(`Refused to open environment file: ${resolved}`);
    }
    const stat = fs.lstatSync(resolved, { throwIfNoEntry: false });
    if (stat && stat.isSymbolicLink()) {
      throw new Error(`Refused symlink graph path: ${resolved}`);
    }
    if (stat && stat.isFile()) {
      if (!resolved.endsWith('.json')) {
        throw new Error(`Graph file must have a .json extension: ${resolved}`);
      }
      return resolved;
    }
    return resolved.endsWith('.json') ? resolved : path.join(resolved, 'graph.json');
  }
  const git = getGitMetadata(repoArg || process.cwd());
  return path.join(defaultOutDir(git.repoRoot), 'graph.json');
}

function formatCallersText(res) {
  if (res.matchKind === 'none') {
    return `No file or exported symbol matching "${res.query}" found in graph.json.\n`;
  }
  const lines = [];
  lines.push(`Callers for ${res.matchKind} "${res.query}" (matched: ${res.targets.join(', ')})`);
  if (res.callers.length === 0) {
    lines.push('  (none)');
  } else {
    for (const c of res.callers) {
      const syms = c.symbols && c.symbols.length ? ` [${c.symbols.join(', ')}]` : '';
      lines.push(`  ${c.location} (${c.confidence}) -> ${c.to}${syms}`);
    }
  }
  return lines.join('\n') + '\n';
}

function formatBlastText(res) {
  if (!res.target) {
    return `No file matching "${res.query}" found in graph.json.\n`;
  }
  const lines = [];
  lines.push(
    `Blast radius for ${res.target} (depth <= ${res.maxDepth}): ` +
    `${res.totalAffected} affected (${res.nonTestAffected} non-test)`,
  );
  if (res.ambiguousMatches) {
    lines.push(`Note: multiple files matched "${res.query}": ${res.ambiguousMatches.join(', ')}`);
  }
  const depths = Object.keys(res.hops).map(Number).sort((a, b) => a - b);
  if (depths.length === 0) {
    lines.push('  (no transitive callers)');
  } else {
    for (const d of depths) {
      const items = res.hops[d];
      lines.push(`Hop ${d} (${items.length}):`);
      for (const item of items) {
        const tag = item.isTest ? ' [test]' : '';
        lines.push(`  ${item.file}${tag}  via ${item.via} (${item.location}, ${item.confidence})`);
      }
    }
  }
  return lines.join('\n') + '\n';
}

function formatTableText(res) {
  if (!res.found) {
    return `Table "${res.table}" not found in graph.json.\n`;
  }
  const lines = [];
  lines.push(`Table: ${res.table} (RLS: ${res.rlsEnabled ? 'enabled' : 'not detected'}, policies: ${res.rlsPolicies.length})`);
  if (res.schemaDefs.length) {
    lines.push('  Defined in:');
    for (const d of res.schemaDefs) lines.push(`    ${d.location} (${d.confidence})`);
  }
  if (res.alterations.length) {
    lines.push(`  Altered in (${res.alterations.length}):`);
    for (const a of res.alterations) lines.push(`    ${a.location} (${a.confidence})`);
  }
  if (res.rlsPolicies.length) {
    lines.push(`  RLS policies (${res.rlsPolicies.length}):`);
    for (const p of res.rlsPolicies) lines.push(`    "${p.policy}" @ ${p.location} (${p.confidence})`);
  }
  if (res.writers.length) {
    lines.push(`  Writers (${res.writers.length}):`);
    for (const w of res.writers) lines.push(`    ${w.location} (${w.confidence})`);
  }
  if (res.readers.length) {
    lines.push(`  Readers (${res.readers.length}):`);
    for (const r of res.readers) lines.push(`    ${r.location} (${r.confidence})`);
  }
  if (res.refs.length) {
    lines.push(`  Other refs (${res.refs.length}):`);
    for (const r of res.refs) lines.push(`    ${r.location} (${r.confidence})`);
  }
  return lines.join('\n') + '\n';
}

function formatStatusText(res) {
  const lines = [];
  lines.push(`status: ${res.status}`);
  lines.push(`graph:  ${res.graphPath}`);
  lines.push(`built:  ${res.headSha || 'none'} (${res.branch || 'no-git'}) at ${res.generatedAt}`);
  lines.push(`head:   ${res.currentHeadSha || 'none'} (${res.currentBranch || 'no-git'})`);
  return lines.join('\n') + '\n';
}

async function main(argv) {
  const [action, ...rest] = argv;
  if (!action || action === '--help' || action === '-h') {
    process.stdout.write(USAGE);
    return;
  }

  const { flags, positionals } = parseMapArgs(rest, action);
  if (flags.help) {
    process.stdout.write(USAGE);
    return;
  }

  if (action === 'build') {
    const startMs = Date.now();
    const repoPath = positionals[0] || process.cwd();
    const git = getGitMetadata(repoPath);
    const outDir = flags.out ? path.resolve(flags.out) : defaultOutDir(git.repoRoot);

    if ((flags.vault && !flags.project) || (!flags.vault && flags.project)) {
      throw new Error('Pass both --vault <path> and --project <slug> together to include Atlas decisions.');
    }

    const graph = buildGraph(repoPath);
    const decisions = flags.vault && flags.project
      ? loadActiveAtlasDecisions(flags.vault, flags.project)
      : [];

    const groundTruth = renderGroundTruth(graph, {
      atlasRequested: Boolean(flags.vault && flags.project),
      projectSlug: flags.project || null,
      decisions,
    });

    assertSafeOutDir(outDir, git.repoRoot);
    fs.mkdirSync(outDir, { recursive: true });
    const outStat = fs.lstatSync(outDir);
    if (!outStat.isDirectory() || outStat.isSymbolicLink()) {
      throw new Error(`Output path is not a regular directory: ${outDir}`);
    }
    // The default output lives inside the scanned repo, so it ignores itself.
    if (!flags.out) writeOutputAtomic(outDir, '.gitignore', '*\n');
    const graphPath = writeOutputAtomic(outDir, 'graph.json', JSON.stringify(graph, null, 2) + '\n');
    const mdPath = writeOutputAtomic(outDir, 'GROUND_TRUTH.md', groundTruth);

    const elapsedMs = Date.now() - startMs;
    const summary = {
      repoName: graph.repoName,
      headSha: graph.headSha,
      branch: graph.branch,
      outDir,
      graphPath,
      groundTruthPath: mdPath,
      groundTruthLines: groundTruth.split('\n').length - 1,
      atlasDecisions: decisions.length,
      elapsedMs,
      stats: graph.stats,
    };

    if (flags.json) {
      process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
    } else {
      process.stdout.write(
        `Built map for ${summary.repoName} @ ${(summary.headSha || 'untracked').slice(0, 12)} in ${elapsedMs}ms\n` +
        `  GROUND_TRUTH.md: ${mdPath} (${summary.groundTruthLines} lines)\n` +
        `  graph.json:      ${graphPath} (${graph.stats.nodes} nodes, ${graph.stats.edges} edges)\n`,
      );
    }
    return;
  }

  if (action === 'callers') {
    const target = positionals[0];
    if (!target) throw new Error('Usage: 00system map callers <file-or-symbol> [--repo <path>] [--out <dir>] [--json]');
    const graphPath = resolveGraphPath(flags.repo, flags.out);
    const graph = loadGraph(graphPath);
    const res = queryCallers(graph, target);
    process.stdout.write(flags.json ? JSON.stringify(res, null, 2) + '\n' : formatCallersText(res));
    return;
  }

  if (action === 'blast') {
    const target = positionals[0];
    if (!target) throw new Error('Usage: 00system map blast <file> [--repo <path>] [--out <dir>] [--depth <1-3>] [--json]');
    const graphPath = resolveGraphPath(flags.repo, flags.out);
    const graph = loadGraph(graphPath);
    const depth = flags.depth ? Number(flags.depth) : 3;
    if (!Number.isInteger(depth) || depth < 1 || depth > 3) {
      throw new Error('--depth must be an integer between 1 and 3.');
    }
    const res = queryBlast(graph, target, depth);
    process.stdout.write(flags.json ? JSON.stringify(res, null, 2) + '\n' : formatBlastText(res));
    return;
  }

  if (action === 'table') {
    const name = positionals[0];
    if (!name) throw new Error('Usage: 00system map table <name> [--repo <path>] [--out <dir>] [--json]');
    const graphPath = resolveGraphPath(flags.repo, flags.out);
    const graph = loadGraph(graphPath);
    const res = queryTable(graph, name);
    process.stdout.write(flags.json ? JSON.stringify(res, null, 2) + '\n' : formatTableText(res));
    return;
  }

  if (action === 'status') {
    const repoPath = positionals[0] || process.cwd();
    const res = queryStatus(repoPath, flags.out);
    process.stdout.write(flags.json ? JSON.stringify(res, null, 2) + '\n' : formatStatusText(res));
    if (res.status === 'stale') {
      process.exitCode = 2;
    }
    return;
  }

  throw new Error(`Unknown map command: ${action}. Run \`00system map --help\`.`);
}

module.exports = {
  main,
  parseMapArgs,
};
