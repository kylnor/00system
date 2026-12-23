'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const INDEX_JS = path.resolve(__dirname, '..', 'index.js');

function tempDir(prefix = '00map-test-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  fs.chmodSync(dir, 0o700);
  return dir;
}

function writeFiles(root, map) {
  for (const [rel, content] of Object.entries(map)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
}

function initGitRepo(dir) {
  execFileSync('git', ['init', '-b', 'main'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['add', '-A'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: dir, stdio: 'ignore' });
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
}

function runCli(args, cwd, envExtra = {}) {
  const cfgPath = path.join(cwd, '.isolated-00system-config.json');
  return spawnSync(process.execPath, [INDEX_JS, ...args], {
    cwd,
    encoding: 'utf8',
    env: {
      ...process.env,
      ZEROSYSTEM_CONFIG: cfgPath,
      ...envExtra,
    },
  });
}

test('00system map build extracts TS/JS, Next routes, wrangler, Python, SQL, env names (never .env values), and supports callers/blast/table/status', () => {
  const dir = tempDir();
  const outDir = path.join(dir, 'map-out');
  const SECRET_VALUE = 'SUPER_SECRET_DOTENV_VALUE_NEVER_READ_42';

  try {
    writeFiles(dir, {
      '.gitignore': '.env\n.env.local\n.00system/\nmap-out/\n',
      '.env': `DATABASE_URL=postgres://${SECRET_VALUE}\nAPI_SECRET=${SECRET_VALUE}\n`,
      '.env.local': `NEXT_PUBLIC_APP_URL=https://${SECRET_VALUE}.example.com\n`,
      'tsconfig.json': JSON.stringify({
        compilerOptions: {
          paths: { '@/*': ['./src/*'] },
        },
      }, null, 2),
      'supabase/migrations/001_init.sql': [
        '-- initial schema',
        'CREATE TABLE public.orders (',
        '  id uuid primary key,',
        '  total integer not null',
        ');',
        'ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;',
        'CREATE POLICY "orders_read_own" ON public.orders FOR SELECT USING (true);',
        'ALTER TABLE public.orders ADD COLUMN status text;',
      ].join('\n') + '\n',
      'src/lib/db.ts': [
        '// process.env.COMMENTED_OUT_ENV',
        'export function getDbClient() {',
        '  const url = process.env.DATABASE_URL;',
        '  return { url, from: (t: string) => ({ select: () => t, insert: () => t }) };',
        '}',
      ].join('\n') + '\n',
      'src/lib/orders.ts': [
        "import { getDbClient } from '@/lib/db';",
        "const buf = Buffer.from('not_a_table');",
        "const arr = Array.from('also_not_a_table');",
        "const bucket = { storage: { from: (b: string) => b } }.storage.from('media_bucket');",
        'export async function listOrders() {',
        "  return getDbClient().from('orders').select('*');",
        '}',
        'export async function createOrder() {',
        "  return getDbClient().from('orders').insert({ total: 10 });",
        '}',
        'export const _unused = [buf, arr, bucket];',
      ].join('\n') + '\n',
      'src/app/api/orders/route.ts': [
        "import { listOrders, createOrder } from '@/lib/orders';",
        'export async function GET() {',
        '  return listOrders();',
        '}',
        'export async function POST() {',
        '  const key = process.env["API_SECRET"];',
        '  return { key, res: await createOrder() };',
        '}',
      ].join('\n') + '\n',
      'src/app/(dashboard)/orders/page.tsx': [
        "import { listOrders } from '@/lib/orders';",
        'export default function OrdersPage() {',
        '  return listOrders();',
        '}',
      ].join('\n') + '\n',
      'workers/cron/wrangler.toml': [
        'name = "orders-cron"',
        'main = "src/index.ts"',
        '[triggers]',
        'crons = ["*/15 * * * *"]',
        '[vars]',
        `CRON_MODE = "${SECRET_VALUE}"`,
      ].join('\n') + '\n',
      'workers/cron/src/index.ts': [
        "import { listOrders } from '../../../src/lib/orders';",
        'export default { fetch: () => listOrders() };',
      ].join('\n') + '\n',
      'scripts/helpers.py': [
        'def normalize_id(x):',
        '    return str(x).strip()',
      ].join('\n') + '\n',
      'scripts/sync.py': [
        'import os',
        'from scripts.helpers import normalize_id',
        '# os.getenv("COMMENTED_PY_ENV")',
        'TOKEN = os.environ.get("SYNC_TOKEN")',
        'SQL = "SELECT * FROM orders"',
        'if __name__ == "__main__":',
        '    print(normalize_id(TOKEN))',
      ].join('\n') + '\n',
    });

    const headSha = initGitRepo(dir);

    // 1. Build
    const buildRes = runCli(['map', 'build', dir, '--out', outDir, '--json'], dir);
    assert.equal(buildRes.status, 0, buildRes.stderr);
    const buildSummary = JSON.parse(buildRes.stdout);
    assert.equal(buildSummary.headSha, headSha);
    assert.equal(buildSummary.branch, 'main');

    const graphPath = path.join(outDir, 'graph.json');
    const mdPath = path.join(outDir, 'GROUND_TRUTH.md');
    assert.ok(fs.existsSync(graphPath));
    assert.ok(fs.existsSync(mdPath));

    const graphRaw = fs.readFileSync(graphPath, 'utf8');
    const mdRaw = fs.readFileSync(mdPath, 'utf8');

    // Secret values from .env / wrangler [vars] must NEVER appear
    assert.ok(!graphRaw.includes(SECRET_VALUE), 'graph.json must never contain secret values');
    assert.ok(!mdRaw.includes(SECRET_VALUE), 'GROUND_TRUTH.md must never contain secret values');
    // Commented-out env vars must not appear
    assert.ok(!graphRaw.includes('COMMENTED_OUT_ENV'));
    assert.ok(!graphRaw.includes('COMMENTED_PY_ENV'));
    // Buffer.from / Array.from / storage.from must not be classified as DB tables
    const tableNames = new Set(JSON.parse(graphRaw).tables.map(t => t.name));
    assert.ok(!tableNames.has('not_a_table'));
    assert.ok(!tableNames.has('also_not_a_table'));
    assert.ok(!tableNames.has('media_bucket'));

    const graph = JSON.parse(graphRaw);
    assert.equal(graph.schemaVersion, 1);
    assert.equal(graph.headSha, headSha);
    assert.ok(graph.edges.length > 0);
    assert.ok(graph.edges.every(e => e.confidence === 'EXTRACTED' && typeof e.location === 'string' && e.location.includes(':')));

    // Verify routes, workers, env vars, tables
    const apiRoute = graph.routes.find(r => r.route === '/api/orders');
    assert.ok(apiRoute, 'expected /api/orders route');
    assert.deepEqual(apiRoute.methods, ['GET', 'POST']);

    const pageRoute = graph.routes.find(r => r.route === '/orders' && r.kind === 'page');
    assert.ok(pageRoute, 'expected /orders page with route group stripped');

    const worker = graph.workers.find(w => w.name === 'orders-cron');
    assert.ok(worker, 'expected orders-cron worker');
    assert.equal(worker.mainFile, 'workers/cron/src/index.ts');

    const envNames = new Set(graph.envVars.map(e => e.name));
    for (const expected of ['DATABASE_URL', 'API_SECRET', 'SYNC_TOKEN', 'CRON_MODE']) {
      assert.ok(envNames.has(expected), `expected env var ${expected}`);
    }

    // 2. Callers by file and by symbol
    const callersFile = runCli(['map', 'callers', 'src/lib/db.ts', '--out', outDir, '--json'], dir);
    assert.equal(callersFile.status, 0, callersFile.stderr);
    const callersFileJson = JSON.parse(callersFile.stdout);
    assert.equal(callersFileJson.matchKind, 'file');
    assert.equal(callersFileJson.callers.length, 1);
    assert.equal(callersFileJson.callers[0].location, 'src/lib/orders.ts:1');

    const callersSym = runCli(['map', 'callers', 'createOrder', '--out', outDir, '--json'], dir);
    assert.equal(callersSym.status, 0, callersSym.stderr);
    const callersSymJson = JSON.parse(callersSym.stdout);
    assert.equal(callersSymJson.matchKind, 'symbol');
    assert.equal(callersSymJson.callers.length, 1);
    assert.equal(callersSymJson.callers[0].from, 'src/app/api/orders/route.ts');

    // 3. Blast radius up to depth 3
    const blastRes = runCli(['map', 'blast', 'src/lib/db.ts', '--out', outDir, '--json'], dir);
    assert.equal(blastRes.status, 0, blastRes.stderr);
    const blastJson = JSON.parse(blastRes.stdout);
    assert.equal(blastJson.target, 'src/lib/db.ts');
    assert.equal(blastJson.hops['1'].length, 1);
    assert.equal(blastJson.hops['1'][0].file, 'src/lib/orders.ts');
    assert.equal(blastJson.hops['2'].length, 3); // api route, page, worker index
    assert.equal(blastJson.hops['3'].length, 1); // worker orders-cron

    // 4. Table query
    const tableRes = runCli(['map', 'table', 'orders', '--out', outDir, '--json'], dir);
    assert.equal(tableRes.status, 0, tableRes.stderr);
    const tableJson = JSON.parse(tableRes.stdout);
    assert.equal(tableJson.found, true);
    assert.equal(tableJson.rlsEnabled, true);
    assert.equal(tableJson.schemaDefs[0].location, 'supabase/migrations/001_init.sql:2');
    assert.equal(tableJson.rlsPolicies[0].policy, 'orders_read_own');
    assert.ok(tableJson.writers.some(w => w.file === 'src/lib/orders.ts'));
    assert.ok(tableJson.readers.some(r => r.file === 'src/lib/orders.ts'));
    assert.ok(tableJson.readers.some(r => r.file === 'scripts/sync.py'));

    // 5. Status: fresh -> commit -> stale (exit 2)
    const freshRes = runCli(['map', 'status', dir, '--out', outDir, '--json'], dir);
    assert.equal(freshRes.status, 0, freshRes.stderr);
    assert.equal(JSON.parse(freshRes.stdout).status, 'fresh');

    fs.writeFileSync(path.join(dir, 'README.md'), '# Updated\n', 'utf8');
    execFileSync('git', ['add', 'README.md'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'second commit'], { cwd: dir, stdio: 'ignore' });

    const staleRes = runCli(['map', 'status', dir, '--out', outDir, '--json'], dir);
    assert.equal(staleRes.status, 2);
    assert.equal(JSON.parse(staleRes.stdout).status, 'stale');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('00system map build --vault --project verifies real Atlas decisions via vault review pipeline, rejects tampering/missing vault, and never renders sources/', () => {
  const dir = tempDir('00map-atlas-');
  const repoDir = path.join(dir, 'repo');
  const vaultDir = path.join(dir, 'vault');
  const outDir = path.join(dir, 'out');
  const draftDir = path.join(dir, 'drafts');
  const RAW_SOURCE_SENTINEL = 'RAW_CHAT_TRANSCRIPT_SHOULD_NEVER_APPEAR_999';

  try {
    writeFiles(repoDir, {
      'src/index.ts': 'export const ok = true;\n',
    });
    initGitRepo(repoDir);

    // Initialize a real 00system vault (with isolated ZEROSYSTEM_CONFIG)
    const initRes = runCli(['init', '--root', vaultDir, '--owner', 'tester', '--synth', 'helper'], dir);
    assert.equal(initRes.status, 0, initRes.stderr);

    // Approve 3 decisions via real `00system memory approve`:
    // 1. active for demo-app (should be included)
    // 2. active for demo-app then tampered on disk (should be quarantined & excluded)
    // 3. active for other-app (should be excluded)
    writeFiles(draftDir, {
      'dec-active.md': 'Ruling: Keep all transactional writes in PostgreSQL with RLS enabled.\n',
      'dec-tampered.md': 'Ruling: Original approved ruling before tampering.\n',
      'dec-other.md': 'Ruling: Belongs to another project.\n',
    });

    const app1 = runCli([
      'memory', 'approve', path.join(draftDir, 'dec-active.md'),
      '--root', vaultDir, '--id', 'dec-active-1', '--kind', 'decision',
      '--title', 'Use PostgreSQL for primary store', '--project', 'demo-app', '--yes',
    ], dir);
    assert.equal(app1.status, 0, app1.stderr);

    const app2 = runCli([
      'memory', 'approve', path.join(draftDir, 'dec-tampered.md'),
      '--root', vaultDir, '--id', 'dec-tampered-1', '--kind', 'decision',
      '--title', 'Tampered decision', '--project', 'demo-app', '--yes',
    ], dir);
    assert.equal(app2.status, 0, app2.stderr);

    // Tamper with dec-tampered-1 body AFTER approval
    const tamperedPath = path.join(vaultDir, 'atlas', 'decisions', 'dec-tampered-1.md');
    fs.appendFileSync(tamperedPath, '\nRuling: UNAPPROVED TAMPERED EDIT\n', 'utf8');

    const app3 = runCli([
      'memory', 'approve', path.join(draftDir, 'dec-other.md'),
      '--root', vaultDir, '--id', 'dec-other-1', '--kind', 'decision',
      '--title', 'Other project decision', '--project', 'other-app', '--yes',
    ], dir);
    assert.equal(app3.status, 0, app3.stderr);

    // Write a raw sources/ event with sentinel text
    writeFiles(vaultDir, {
      'sources/events/2026/12/chat.md': [
        '---',
        'schema: 1',
        'id: "e-chat-1"',
        'kind: "event"',
        'status: "active"',
        'scope: "sources"',
        'author: {"id":"tester","role":"user"}',
        'authority: "user_statement"',
        'source_channel: "cli_manual"',
        'recorded_at: "2026-12-05T10:00:00.000Z"',
        'event_at: "2026-12-05T10:00:00.000Z"',
        'project: "demo-app"',
        '---',
        RAW_SOURCE_SENTINEL,
      ].join('\n') + '\n',
    });

    const res = runCli(
      ['map', 'build', repoDir, '--out', outDir, '--vault', vaultDir, '--project', 'demo-app'],
      repoDir,
    );
    assert.equal(res.status, 0, res.stderr);
    const md = fs.readFileSync(path.join(outDir, 'GROUND_TRUTH.md'), 'utf8');
    assert.ok(md.includes('## Active Decisions (from Atlas: `demo-app`)'));
    assert.ok(md.includes('dec-active-1'));
    assert.ok(md.includes('Use PostgreSQL for primary store'));
    assert.ok(md.includes('Ruling: Keep all transactional writes in PostgreSQL with RLS enabled.'), 'Atlas ruling summary must be rendered');
    assert.ok(!md.includes('dec-tampered-1'), 'tampered decision must be quarantined');
    assert.ok(!md.includes('UNAPPROVED TAMPERED EDIT'));
    assert.ok(!md.includes('dec-other-1'));
    assert.ok(!md.includes(RAW_SOURCE_SENTINEL));

    // Missing or symlinked --vault must fail with non-zero exit
    const missingVault = runCli(
      ['map', 'build', repoDir, '--out', outDir, '--vault', path.join(dir, 'does-not-exist'), '--project', 'demo-app'],
      repoDir,
    );
    assert.notEqual(missingVault.status, 0);

    const symVault = path.join(dir, 'sym-vault');
    fs.symlinkSync(vaultDir, symVault, 'dir');
    const symVaultRes = runCli(
      ['map', 'build', repoDir, '--out', outDir, '--vault', symVault, '--project', 'demo-app'],
      repoDir,
    );
    assert.notEqual(symVaultRes.status, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('GROUND_TRUTH.md enforces <= 250 lines budget even on large repos', () => {
  const dir = tempDir('00map-large-');
  const outDir = path.join(dir, 'out');
  try {
    const files = {};
    let sql = '';
    for (let i = 0; i < 60; i++) {
      sql += `CREATE TABLE public.tbl_${i} (id int);\n`;
      files[`src/app/api/r${i}/route.ts`] = `export async function GET() { return process.env.VAR_${i}; }\n`;
      files[`src/app/p${i}/page.tsx`] = `export default function P${i}() { return null; }\n`;
    }
    files['supabase/migrations/001.sql'] = sql;
    writeFiles(dir, files);

    const res = runCli(['map', 'build', dir, '--out', outDir], dir);
    assert.equal(res.status, 0, res.stderr);
    const md = fs.readFileSync(path.join(outDir, 'GROUND_TRUTH.md'), 'utf8');
    const lineCount = md.split('\n').length;
    assert.ok(lineCount <= 250, `Expected <= 250 lines, got ${lineCount}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('security and extraction edge cases: symlinks, .env refusal, aliased exports, Python submodules, SQL DELETE/RLS DISABLE, wrangler lines', () => {
  const root = tempDir('00map-edge-');
  const repoDir = path.join(root, 'repo');
  const outsideDir = path.join(root, 'outside');
  const outDir = path.join(root, 'out');
  const OUTSIDE_SENTINEL = 'OUTSIDE_SYMLINK_SECRET_ENV';

  try {
    writeFiles(outsideDir, {
      'leak.ts': `export const x = process.env.${OUTSIDE_SENTINEL};\n`,
    });
    writeFiles(repoDir, {
      '.env.local': 'TOP_SECRET=never-open\n',
      'supabase/migrations/001.sql': [
        'CREATE TABLE public.items (id int);',
        'ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;',
      ].join('\n') + '\n',
      'supabase/migrations/002.sql': [
        'ALTER TABLE public.items DISABLE ROW LEVEL SECURITY;',
        'CREATE TABLE public.same_line_rls (id int);',
        'ALTER TABLE public.same_line_rls DISABLE ROW LEVEL SECURITY; ALTER TABLE public.same_line_rls ENABLE ROW LEVEL SECURITY;',
      ].join('\n') + '\n',
      'src/lib/handler.ts': 'export async function handleGet() { return 1; }\n',
      'src/lib/Foo.ts': 'export default function Foo() { return 1; }\nexport const bar = 2;\n',
      'src/lib/reexport-foo.ts': "export { default } from './Foo';\n",
      'src/lib/use-foo.ts': [
        "import RenamedFoo, { bar } from './Foo';",
        'const re = /[/*]/;',
        'const envAfterRegex = process.env.AFTER_REGEX_ENV;',
        'let n = 1; const q = n++ / 2; // process.env.COMMENT_AFTER_POSTFIX_DIV',
        'const envAfterDiv = process.env.AFTER_POSTFIX_DIV;',
        'export const v = [RenamedFoo, bar, re, envAfterRegex, q, envAfterDiv];',
      ].join('\n') + '\n',
      'src/app/api/items/route.ts': "export { handleGet as GET } from '../../../lib/handler';\n",
      'src/lib/queries.ts': [
        "const q = db.from('items')",
        'cache.delete(key)',
        "run(db.from('items'), cache.delete(key))",
        "db.from('other_tbl').where({ a: 1 }).filter(/foo)/).delete()",
        'const delSql = "DELETE FROM items WHERE id = 1"',
        'export { q, delSql }',
      ].join('\n') + '\n',
      'scripts/mod_a.py': 'def a(): pass\n',
      'scripts/mod_b.py': 'def b(): pass\n',
      'scripts/run.py': 'from scripts import (\n  mod_a,\n  mod_b,\n)\n',
      'workers/w/wrangler.toml': [
        'name = "edge-worker"',
        '# comment',
        'main = "index.ts"',
        'vars = { WORKER_KEY = "val" }',
        '[env.prod.vars]',
        'WORKER_KEY = "override"',
      ].join('\n') + '\n',
      'workers/w/index.ts': 'export default {};\n',
      'workers/j/wrangler.jsonc': [
        '{',
        '  // "vars": { "JSON_API_URL": "commented" }',
        '  "name": "json-worker",',
        '  "main": "index.ts",',
        '  "env": {',
        '    "prod": {',
        '      "vars": { "JSON_API_URL": "override" }',
        '    }',
        '  },',
        '  "vars": {',
        '    /* "JSON_API_URL": "block-commented" */',
        '    "NESTED_OBJ": { "JSON_API_URL": "nested" },',
        '    "JSON_API_URL": "root"',
        '  }',
        '}',
      ].join('\n') + '\n',
      'workers/j/index.ts': 'export default {};\n',
    });

    // Symlinked directory pointing outside repo must be skipped
    fs.symlinkSync(outsideDir, path.join(repoDir, 'linked_dir'), 'dir');

    const buildRes = runCli(['map', 'build', repoDir, '--out', outDir], repoDir);
    assert.equal(buildRes.status, 0, buildRes.stderr);

    const graph = JSON.parse(fs.readFileSync(path.join(outDir, 'graph.json'), 'utf8'));
    assert.ok(!JSON.stringify(graph).includes(OUTSIDE_SENTINEL), 'symlinked parent dir must not be scanned');

    // Aliased re-export preserves GET on route
    const itemsRoute = graph.routes.find(r => r.route === '/api/items');
    assert.ok(itemsRoute, 'expected /api/items route');
    assert.deepEqual(itemsRoute.methods, ['GET']);

    // Python multi-symbol submodule import emits both edges
    const pyImports = graph.edges.filter(e => e.type === 'IMPORTS' && e.from === 'file:scripts/run.py').map(e => e.to).sort();
    assert.deepEqual(pyImports, ['file:scripts/mod_a.py', 'file:scripts/mod_b.py']);

    // Semicolon-free .from('items') + sibling arg cache.delete(key) stay 'ref' (not 'write'),
    // .where({ a: 1 }).delete() IS 'write', SQL DELETE is 'write' only (not 'read'), RLS DISABLE -> false, same-line DISABLE;ENABLE -> true
    const itemsTable = JSON.parse(runCli(['map', 'table', 'items', '--out', outDir, '--json'], repoDir).stdout);
    assert.equal(itemsTable.rlsEnabled, false, 'RLS DISABLE in later migration must set rlsEnabled=false');
    assert.equal(itemsTable.readers.length, 0, 'SQL DELETE FROM items must not also count as a read');
    assert.equal(itemsTable.writers.length, 1, 'SQL DELETE FROM items must count as write');
    assert.equal(itemsTable.refs.length, 2, 'non-chained .from(items) calls must stay ref');

    const otherTable = JSON.parse(runCli(['map', 'table', 'other_tbl', '--out', outDir, '--json'], repoDir).stdout);
    assert.equal(otherTable.writers.length, 1, '.where({ a: 1 }).delete() must be classified as write');

    const sameLineRls = JSON.parse(runCli(['map', 'table', 'same_line_rls', '--out', outDir, '--json'], repoDir).stdout);
    assert.equal(sameLineRls.rlsEnabled, true, 'DISABLE then ENABLE on same line must end enabled');

    // Regex literal /[/*]/ and postfix ++ / must work cleanly; renamed default import matches callers Foo
    assert.ok(graph.envVars.some(e => e.name === 'AFTER_REGEX_ENV'), 'env var after /[/*]/ regex literal must be extracted');
    assert.ok(graph.envVars.some(e => e.name === 'AFTER_POSTFIX_DIV'), 'env var after n++ / 2 must be extracted');
    assert.ok(!graph.envVars.some(e => e.name === 'COMMENT_AFTER_POSTFIX_DIV'), 'comment after n++ / 2 must be stripped');
    const fooCallers = JSON.parse(runCli(['map', 'callers', 'Foo', '--out', outDir, '--json'], repoDir).stdout);
    assert.equal(fooCallers.matchKind, 'symbol');
    assert.deepEqual(fooCallers.callers.map(c => c.from), ['src/lib/reexport-foo.ts', 'src/lib/use-foo.ts']);

    // Wrangler edges report actual line numbers (including inline TOML vars = { ... } and JSONC depth-1 vars after env)
    const workerMainEdge = graph.edges.find(e => e.type === 'WORKER_ENTRYPOINT' && e.from === 'worker:edge-worker');
    assert.equal(workerMainEdge.line, 3);
    const workerVarEdge = graph.edges.find(e => e.type === 'READS_ENV' && e.envVar === 'WORKER_KEY');
    assert.equal(workerVarEdge.line, 4);
    const jsonVarEdge = graph.edges.find(e => e.type === 'READS_ENV' && e.envVar === 'JSON_API_URL');
    assert.equal(jsonVarEdge.line, 13);

    // Query refuses .env.local and refuses symlinked graph.json
    const envQuery = runCli(['map', 'table', 'items', '--out', path.join(repoDir, '.env.local')], repoDir);
    assert.notEqual(envQuery.status, 0);

    const symlinkGraph = path.join(root, 'linked.json');
    fs.symlinkSync(path.join(outDir, 'graph.json'), symlinkGraph);
    const symQuery = runCli(['map', 'table', 'items', '--out', symlinkGraph], repoDir);
    assert.notEqual(symQuery.status, 0);

    // Build refuses symlinked outDir
    const symOut = path.join(root, 'sym-out');
    fs.symlinkSync(outsideDir, symOut, 'dir');
    const symBuild = runCli(['map', 'build', repoDir, '--out', symOut], repoDir);
    assert.notEqual(symBuild.status, 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('00system map cites the line an import sits on and keeps default output out of git status', () => {
  const dir = tempDir();
  try {
    writeFiles(dir, {
      'src/a.ts': 'export const a = 1;\nexport const b = 2;\n',
      'src/adjacent.ts': "import fs from 'node:fs';\nimport { a } from './a';\nexport const x = [fs, a];\n",
      'src/spaced.ts': "const y = 1;\n\n\nimport { a } from './a';\nexport const x = [y, a];\n",
      'src/after-comment.ts': "// one\n// two\nimport { a } from './a';\nexport const x = a;\n",
      'src/same-line.ts': "const y = 1; import { a } from './a';\nexport const x = [y, a];\n",
      'src/reexport.ts': "const y = 1;\n\nexport { a } from './a';\nexport const x = y;\n",
    });
    initGitRepo(dir);
    const cwd = tempDir();
    try {
      const build = runCli(['map', 'build', dir], cwd);
      assert.equal(build.status, 0, build.stderr);
      const res = runCli(['map', 'callers', 'src/a.ts', '--repo', dir, '--json'], cwd);
      assert.equal(res.status, 0, res.stderr);
      assert.deepEqual(JSON.parse(res.stdout).callers.map(c => c.location).sort(), [
        'src/adjacent.ts:2',
        'src/after-comment.ts:3',
        'src/reexport.ts:3',
        'src/same-line.ts:1',
        'src/spaced.ts:4',
      ]);
      const status = execFileSync('git', ['status', '--porcelain'], { cwd: dir, encoding: 'utf8' });
      assert.equal(status, '');
    } finally {
      fs.rmSync(cwd, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
