'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { getGitMetadata, listRepoFiles, isEnvFile, readConfinedFile } = require('./git');
const {
  TS_JS_EXTS,
  loadPathAliases,
  extractTsJs,
  extractPython,
  extractSql,
  extractWrangler,
  isTestFile,
} = require('./extractors');

const SCHEMA_VERSION = 1;

function defaultOutDir(repoRoot) {
  return path.join(repoRoot, '.00system', 'map');
}

function buildGraph(repoPath) {
  const git = getGitMetadata(repoPath);
  const files = listRepoFiles(git.repoRoot, git.isGit);
  const fileSet = new Set(files);

  const readFileText = relPath => {
    if (isEnvFile(relPath)) return '';
    return readConfinedFile(git.repoRoot, relPath);
  };

  // Load tsconfig/jsconfig path aliases
  const configFiles = files.filter(f => {
    const base = path.posix.basename(f);
    return base === 'tsconfig.json' || base === 'jsconfig.json';
  });
  const aliasConfigs = loadPathAliases(configFiles, readFileText);

  const nodesMap = new Map();
  const edges = [];
  const edgeDedup = new Set();

  const addNode = (id, data) => {
    const existing = nodesMap.get(id);
    if (existing) {
      Object.assign(existing, data);
      return existing;
    }
    const node = { id, ...data };
    nodesMap.set(id, node);
    return node;
  };

  const addEdge = edge => {
    const location = `${edge.file}:${edge.line}`;
    const key = `${edge.type}|${edge.from}|${edge.to}|${location}|${edge.op || ''}|${edge.policy || ''}`;
    if (edgeDedup.has(key)) return;
    edgeDedup.add(key);
    edges.push({
      ...edge,
      location,
      confidence: 'EXTRACTED',
    });
  };

  // Pass 1: SQL schema files + Wrangler configs
  const tablesMap = new Map();
  const ensureTable = name => {
    let t = tablesMap.get(name);
    if (!t) {
      t = {
        name,
        definedIn: [],
        alteredIn: [],
        rlsEnabled: false,
        rlsEnabledIn: [],
        policies: [],
        readers: new Set(),
        writers: new Set(),
        refs: new Set(),
      };
      tablesMap.set(name, t);
      addNode(`table:${name}`, { type: 'table', name });
    }
    return t;
  };

  const sqlFiles = files.filter(f => f.endsWith('.sql'));
  for (const relPath of sqlFiles) {
    let content;
    try {
      content = readFileText(relPath);
    } catch {
      continue;
    }
    const sql = extractSql(relPath, content);
    const fileId = `file:${relPath}`;
    addNode(fileId, {
      type: 'file',
      path: relPath,
      language: 'sql',
      isTest: sql.isTest,
      exports: [],
    });

    for (const item of sql.tablesCreated) {
      if (item.isTest) continue;
      const t = ensureTable(item.table);
      t.definedIn.push(`${item.file}:${item.line}`);
      addEdge({ type: 'DEFINES_TABLE', from: fileId, to: `table:${item.table}`, file: item.file, line: item.line });
    }
    for (const item of sql.tablesAltered) {
      if (item.isTest) continue;
      const t = ensureTable(item.table);
      t.alteredIn.push(`${item.file}:${item.line}`);
      addEdge({ type: 'ALTERS_TABLE', from: fileId, to: `table:${item.table}`, file: item.file, line: item.line });
    }
    const rlsEvents = [
      ...sql.rlsEnabled.map(item => ({ ...item, kind: 'enable' })),
      ...(sql.rlsDisabled || []).map(item => ({ ...item, kind: 'disable' })),
    ].sort((a, b) => (a.offset ?? a.line) - (b.offset ?? b.line));
    for (const item of rlsEvents) {
      if (item.isTest) continue;
      const t = ensureTable(item.table);
      if (item.kind === 'enable') {
        t.rlsEnabled = true;
        t.rlsEnabledIn.push(`${item.file}:${item.line}`);
        addEdge({ type: 'RLS_ENABLED', from: fileId, to: `table:${item.table}`, file: item.file, line: item.line });
      } else {
        t.rlsEnabled = false;
        addEdge({ type: 'RLS_DISABLED', from: fileId, to: `table:${item.table}`, file: item.file, line: item.line });
      }
    }
    for (const item of sql.rlsPolicies) {
      if (item.isTest) continue;
      const t = ensureTable(item.table);
      t.policies.push({ policy: item.policy, location: `${item.file}:${item.line}` });
      addEdge({
        type: 'RLS_POLICY',
        from: fileId,
        to: `table:${item.table}`,
        policy: item.policy,
        file: item.file,
        line: item.line,
      });
    }
  }

  const knownTables = new Set(tablesMap.keys());
  const workers = [];
  const envMap = new Map();

  const recordEnv = (name, fromId, file, line) => {
    let entry = envMap.get(name);
    if (!entry) {
      entry = { name, files: new Set(), refCount: 0 };
      envMap.set(name, entry);
      addNode(`env:${name}`, { type: 'env', name });
    }
    entry.files.add(file);
    entry.refCount += 1;
    addEdge({ type: 'READS_ENV', from: fromId, to: `env:${name}`, envVar: name, file, line });
  };

  const wranglerFiles = files.filter(f => {
    const base = path.posix.basename(f);
    return base === 'wrangler.toml' || base === 'wrangler.json' || base === 'wrangler.jsonc';
  });
  for (const relPath of wranglerFiles) {
    let content;
    try {
      content = readFileText(relPath);
    } catch {
      continue;
    }
    const w = extractWrangler(relPath, content, fileSet);
    if (!w) continue;
    workers.push(w);
    const workerId = `worker:${w.name}`;
    addNode(workerId, {
      type: 'worker',
      name: w.name,
      configFile: w.configFile,
      mainFile: w.mainFile,
      routes: w.routes,
      crons: w.crons,
    });
    if (w.mainFile) {
      addEdge({
        type: 'WORKER_ENTRYPOINT',
        from: workerId,
        to: `file:${w.mainFile}`,
        file: w.configFile,
        line: w.mainLine || 1,
      });
    }
    for (const ev of w.envVars || []) {
      recordEnv(ev.name, workerId, w.configFile, ev.line || 1);
    }
  }

  // Pass 2: TS/JS & Python source files
  const routes = [];
  const ctx = { fileSet, aliasConfigs, knownTables };

  for (const relPath of files) {
    const ext = path.posix.extname(relPath).toLowerCase();
    const isTsJs = TS_JS_EXTS.has(ext);
    const isPy = ext === '.py';
    if (!isTsJs && !isPy) continue;

    let content;
    try {
      content = readFileText(relPath);
    } catch {
      continue;
    }

    const fileId = `file:${relPath}`;
    const testFlag = isTestFile(relPath);

    if (isTsJs) {
      const res = extractTsJs(relPath, content, ctx);
      addNode(fileId, {
        type: 'file',
        path: relPath,
        language: res.language,
        isTest: testFlag,
        exports: res.exports,
        defaultExport: res.defaultExport || null,
      });

      if (res.route) {
        routes.push({
          kind: res.route.kind,
          route: res.route.route,
          methods: res.route.methods,
          file: relPath,
        });
      }

      for (const imp of res.imports) {
        if (!imp.resolved) continue;
        addEdge({
          type: 'IMPORTS',
          from: fileId,
          to: `file:${imp.resolved}`,
          specifier: imp.specifier,
          symbols: imp.symbols,
          hasDefaultImport: Boolean(imp.hasDefaultImport),
          file: imp.file,
          line: imp.line,
        });
      }

      for (const ref of res.tableRefs) {
        const t = ensureTable(ref.table);
        if (ref.op === 'write') t.writers.add(relPath);
        else if (ref.op === 'read') t.readers.add(relPath);
        else t.refs.add(relPath);
        addEdge({
          type: 'USES_TABLE',
          from: fileId,
          to: `table:${ref.table}`,
          op: ref.op,
          file: ref.file,
          line: ref.line,
        });
      }

      for (const ev of res.envVars) {
        recordEnv(ev.name, fileId, ev.file, ev.line);
      }
    } else if (isPy) {
      const res = extractPython(relPath, content, ctx);
      addNode(fileId, {
        type: 'file',
        path: relPath,
        language: 'python',
        isTest: testFlag,
        exports: res.exports,
      });

      for (const ep of res.entrypoints) {
        routes.push({
          kind: ep.kind,
          route: ep.route,
          methods: ep.methods,
          file: relPath,
        });
      }

      for (const imp of res.imports) {
        if (!imp.resolved) continue;
        addEdge({
          type: 'IMPORTS',
          from: fileId,
          to: `file:${imp.resolved}`,
          specifier: imp.specifier,
          symbols: imp.symbols,
          hasDefaultImport: Boolean(imp.hasDefaultImport),
          file: imp.file,
          line: imp.line,
        });
      }

      for (const ref of res.tableRefs) {
        const t = ensureTable(ref.table);
        if (ref.op === 'write') t.writers.add(relPath);
        else if (ref.op === 'read') t.readers.add(relPath);
        else t.refs.add(relPath);
        addEdge({
          type: 'USES_TABLE',
          from: fileId,
          to: `table:${ref.table}`,
          op: ref.op,
          file: ref.file,
          line: ref.line,
        });
      }

      for (const ev of res.envVars) {
        recordEnv(ev.name, fileId, ev.file, ev.line);
      }
    }
  }

  // Compute in-degree / out-degree for file nodes based on unique importing files
  const callersByFile = new Map();
  const nonTestCallersByFile = new Map();
  const calleesByFile = new Map();

  for (const edge of edges) {
    if (edge.type !== 'IMPORTS') continue;
    const fromNode = nodesMap.get(edge.from);
    if (!callersByFile.has(edge.to)) callersByFile.set(edge.to, new Set());
    callersByFile.get(edge.to).add(edge.from);

    if (!nonTestCallersByFile.has(edge.to)) nonTestCallersByFile.set(edge.to, new Set());
    if (!fromNode || !fromNode.isTest) {
      nonTestCallersByFile.get(edge.to).add(edge.from);
    }

    if (!calleesByFile.has(edge.from)) calleesByFile.set(edge.from, new Set());
    calleesByFile.get(edge.from).add(edge.to);
  }

  const fileNodes = [];
  for (const node of nodesMap.values()) {
    if (node.type === 'file') {
      node.inDegree = callersByFile.has(node.id) ? callersByFile.get(node.id).size : 0;
      node.nonTestInDegree = nonTestCallersByFile.has(node.id) ? nonTestCallersByFile.get(node.id).size : 0;
      node.outDegree = calleesByFile.has(node.id) ? calleesByFile.get(node.id).size : 0;
      fileNodes.push(node);
    }
  }

  // Top 15 God Nodes (non-test files ranked by nonTestInDegree, then inDegree)
  const godNodes = fileNodes
    .filter(n => !n.isTest && n.inDegree > 0)
    .sort((a, b) => (b.nonTestInDegree - a.nonTestInDegree) || (b.inDegree - a.inDegree) || a.path.localeCompare(b.path))
    .slice(0, 15)
    .map(n => ({
      path: n.path,
      inDegree: n.inDegree,
      nonTestInDegree: n.nonTestInDegree,
      outDegree: n.outDegree,
    }));

  // Serialize tables summary
  const tables = Array.from(tablesMap.values())
    .sort((a, b) => a.name.localeCompare(b.name))
    .map(t => ({
      name: t.name,
      definedIn: Array.from(new Set(t.definedIn)),
      alteredIn: Array.from(new Set(t.alteredIn)),
      rlsEnabled: t.rlsEnabled,
      policiesCount: t.policies.length,
      readers: Array.from(t.readers).sort(),
      writers: Array.from(t.writers).sort(),
      refs: Array.from(t.refs).sort(),
    }));

  // Serialize env vars summary (names only)
  const envVars = Array.from(envMap.values())
    .sort((a, b) => a.name.localeCompare(b.name))
    .map(e => ({
      name: e.name,
      fileCount: e.files.size,
      refCount: e.refCount,
    }));

  routes.sort((a, b) => a.route.localeCompare(b.route) || a.file.localeCompare(b.file));
  workers.sort((a, b) => a.name.localeCompare(b.name));

  const nodes = Array.from(nodesMap.values()).sort((a, b) => a.id.localeCompare(b.id));

  return {
    schemaVersion: SCHEMA_VERSION,
    repoName: path.basename(git.repoRoot),
    headSha: git.headSha,
    branch: git.branch,
    generatedAt: new Date().toISOString(),
    stats: {
      filesScanned: fileNodes.length,
      nodes: nodes.length,
      edges: edges.length,
      routes: routes.length,
      workers: workers.length,
      tables: tables.length,
      envVars: envVars.length,
    },
    routes,
    workers,
    godNodes,
    tables,
    envVars,
    nodes,
    edges,
  };
}

function loadGraph(graphPath) {
  if (isEnvFile(graphPath)) {
    throw new Error(`Refused to open environment file as graph: ${graphPath}`);
  }
  const noFollow = process.platform !== 'win32' && typeof fs.constants.O_NOFOLLOW === 'number'
    ? fs.constants.O_NOFOLLOW
    : 0;
  let raw;
  try {
    const lstat = fs.lstatSync(graphPath);
    if (!lstat.isFile() || lstat.isSymbolicLink()) {
      throw new Error(`Graph path must be a regular file (not a symlink): ${graphPath}`);
    }
    const fd = fs.openSync(graphPath, fs.constants.O_RDONLY | noFollow);
    try {
      raw = fs.readFileSync(fd, 'utf8');
    } finally {
      fs.closeSync(fd);
    }
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new Error(`No map found at ${graphPath}. Run \`00system map build\` first.`);
    }
    throw err;
  }
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.nodes) || !Array.isArray(parsed.edges)) {
    throw new Error(`Invalid graph.json at ${graphPath}`);
  }
  return parsed;
}

function resolveFileNodeIds(graph, query) {
  const cleaned = String(query || '').trim().replace(/^file:/, '').replace(/^\.\//, '');
  if (!cleaned) return [];
  const fileNodes = graph.nodes.filter(n => n.type === 'file');

  // 1. Exact path match
  const exact = fileNodes.filter(n => n.path === cleaned);
  if (exact.length) return exact.map(n => n.id);

  // 2. Suffix path match (e.g. 'lib/supabase.ts' or 'supabase.ts')
  const suffix = fileNodes.filter(n => n.path.endsWith('/' + cleaned) || n.path === cleaned);
  if (suffix.length) return suffix.map(n => n.id);

  return [];
}

function queryCallers(graph, target) {
  const cleaned = String(target || '').trim();
  if (!cleaned) throw new Error('Provide a file path or symbol name.');

  const matchedFileIds = resolveFileNodeIds(graph, cleaned);
  const matchedBy = [];

  if (matchedFileIds.length > 0) {
    const idSet = new Set(matchedFileIds);
    const callers = graph.edges
      .filter(e => (e.type === 'IMPORTS' || e.type === 'WORKER_ENTRYPOINT') && idSet.has(e.to))
      .map(e => ({
        from: e.from.replace(/^(?:file|worker):/, ''),
        to: e.to.replace(/^file:/, ''),
        type: e.type,
        location: e.location,
        confidence: e.confidence,
        symbols: e.symbols || [],
      }))
      .sort((a, b) => a.from.localeCompare(b.from) || a.location.localeCompare(b.location));

    return {
      query: cleaned,
      matchKind: 'file',
      targets: matchedFileIds.map(id => id.replace(/^file:/, '')),
      callers,
    };
  }

  // Fallback: symbol lookup in exported symbols
  const exportingNodes = graph.nodes.filter(
    n => n.type === 'file' && Array.isArray(n.exports) && n.exports.includes(cleaned),
  );
  if (exportingNodes.length > 0) {
    const idSet = new Set(exportingNodes.map(n => n.id));
    const defaultExportIds = new Set(exportingNodes.filter(n => n.defaultExport === cleaned).map(n => n.id));
    for (const n of exportingNodes) matchedBy.push(n.path);
    const callers = graph.edges
      .filter(e => e.type === 'IMPORTS' && idSet.has(e.to))
      .filter(e =>
        !Array.isArray(e.symbols) ||
        e.symbols.length === 0 ||
        e.symbols.includes(cleaned) ||
        ((Boolean(e.hasDefaultImport) || e.symbols.includes('default')) && defaultExportIds.has(e.to)),
      )
      .map(e => ({
        from: e.from.replace(/^file:/, ''),
        to: e.to.replace(/^file:/, ''),
        type: e.type,
        location: e.location,
        confidence: e.confidence,
        symbols: e.symbols || [],
      }))
      .sort((a, b) => a.from.localeCompare(b.from) || a.location.localeCompare(b.location));

    return {
      query: cleaned,
      matchKind: 'symbol',
      targets: matchedBy,
      callers,
    };
  }

  return {
    query: cleaned,
    matchKind: 'none',
    targets: [],
    callers: [],
  };
}

function queryBlast(graph, target, maxDepth = 3) {
  const depthLimit = Math.max(1, Math.min(3, Number(maxDepth) || 3));
  const matchedFileIds = resolveFileNodeIds(graph, target);
  if (matchedFileIds.length === 0) {
    return {
      query: target,
      target: null,
      maxDepth: depthLimit,
      totalAffected: 0,
      nonTestAffected: 0,
      hops: {},
    };
  }

  const nodeById = new Map(graph.nodes.map(n => [n.id, n]));
  const reverseAdj = new Map();
  for (const edge of graph.edges) {
    if (edge.type !== 'IMPORTS' && edge.type !== 'WORKER_ENTRYPOINT') continue;
    if (!reverseAdj.has(edge.to)) reverseAdj.set(edge.to, []);
    reverseAdj.get(edge.to).push(edge);
  }

  const startId = matchedFileIds[0];
  const visited = new Set([startId]);
  const hops = {};
  let frontier = [startId];
  let totalAffected = 0;
  let nonTestAffected = 0;

  for (let depth = 1; depth <= depthLimit; depth++) {
    const nextFrontier = [];
    const hopItems = [];
    for (const current of frontier) {
      const incoming = reverseAdj.get(current) || [];
      for (const edge of incoming) {
        if (visited.has(edge.from)) continue;
        visited.add(edge.from);
        nextFrontier.push(edge.from);
        const node = nodeById.get(edge.from);
        const isTest = Boolean(node && node.isTest);
        totalAffected += 1;
        if (!isTest) nonTestAffected += 1;
        hopItems.push({
          file: edge.from.replace(/^(?:file|worker):/, ''),
          via: current.replace(/^file:/, ''),
          location: edge.location,
          confidence: edge.confidence,
          isTest,
        });
      }
    }
    hopItems.sort((a, b) => a.file.localeCompare(b.file));
    if (hopItems.length > 0) {
      hops[depth] = hopItems;
    }
    frontier = nextFrontier;
    if (frontier.length === 0) break;
  }

  return {
    query: target,
    target: startId.replace(/^file:/, ''),
    ambiguousMatches: matchedFileIds.length > 1 ? matchedFileIds.map(id => id.replace(/^file:/, '')) : undefined,
    maxDepth: depthLimit,
    totalAffected,
    nonTestAffected,
    hops,
  };
}

function queryTable(graph, tableName) {
  const norm = String(tableName || '').trim().toLowerCase().replace(/^public\./, '');
  if (!norm) throw new Error('Provide a table name.');
  const tableId = `table:${norm}`;

  const schemaDefs = [];
  const alterations = [];
  const rlsEnabled = [];
  const rlsDisabled = [];
  const rlsPolicies = [];
  const writers = [];
  const readers = [];
  const refs = [];

  for (const edge of graph.edges) {
    if (edge.to !== tableId) continue;
    const item = {
      file: edge.from.replace(/^file:/, ''),
      location: edge.location,
      confidence: edge.confidence,
    };
    if (edge.type === 'DEFINES_TABLE') schemaDefs.push(item);
    else if (edge.type === 'ALTERS_TABLE') alterations.push(item);
    else if (edge.type === 'RLS_ENABLED') rlsEnabled.push(item);
    else if (edge.type === 'RLS_DISABLED') rlsDisabled.push(item);
    else if (edge.type === 'RLS_POLICY') rlsPolicies.push({ ...item, policy: edge.policy });
    else if (edge.type === 'USES_TABLE') {
      if (edge.op === 'write') writers.push(item);
      else if (edge.op === 'read') readers.push(item);
      else refs.push(item);
    }
  }

  const found = (schemaDefs.length + alterations.length + rlsEnabled.length + rlsDisabled.length +
    rlsPolicies.length + writers.length + readers.length + refs.length) > 0;
  const tableSummary = Array.isArray(graph.tables) ? graph.tables.find(t => t.name === norm) : null;
  const isRlsActive = tableSummary
    ? Boolean(tableSummary.rlsEnabled)
    : (rlsEnabled.length > 0 && rlsDisabled.length === 0);

  return {
    table: norm,
    found,
    rlsEnabled: isRlsActive,
    schemaDefs,
    alterations,
    rlsPolicies,
    writers,
    readers,
    refs,
  };
}

function queryStatus(repoPath, outDir) {
  const git = getGitMetadata(repoPath);
  const resolvedOut = outDir ? path.resolve(outDir) : defaultOutDir(git.repoRoot);
  const graphPath = path.join(resolvedOut, 'graph.json');
  const graph = loadGraph(graphPath);

  let status = 'unknown';
  if (git.headSha && graph.headSha) {
    status = git.headSha === graph.headSha ? 'fresh' : 'stale';
  }

  return {
    status,
    graphPath,
    headSha: graph.headSha,
    currentHeadSha: git.headSha,
    branch: graph.branch,
    currentBranch: git.branch,
    generatedAt: graph.generatedAt,
    stats: graph.stats,
  };
}

module.exports = {
  SCHEMA_VERSION,
  defaultOutDir,
  buildGraph,
  loadGraph,
  queryCallers,
  queryBlast,
  queryTable,
  queryStatus,
};
