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

test('00system map build --vault --project includes ONLY active reviewed Atlas decisions and never reads sources/', () => {
  const dir = tempDir('00map-atlas-');
  const repoDir = path.join(dir, 'repo');
  const vaultDir = path.join(dir, 'vault');
  const outDir = path.join(dir, 'out');
  const RAW_SOURCE_SENTINEL = 'RAW_CHAT_TRANSCRIPT_SHOULD_NEVER_APPEAR_999';

  try {
    writeFiles(repoDir, {
      'src/index.ts': 'export const ok = true;\n',
    });
    initGitRepo(repoDir);

    writeFiles(vaultDir, {
      'atlas/decisions/active-match.md': [
        '---',
        'schema: 1',
        'id: "dec-active-1"',
        'kind: "decision"',
        'status: "active"',
        'authority: "reviewed"',
        'project: "demo-app"',
        'recorded_at: "2026-12-05T10:00:00.000Z"',
        'title: "Use PostgreSQL for primary store"',
        '---',
        '',
        'Ruling: Keep all transactional writes in PostgreSQL with RLS enabled.',
      ].join('\n') + '\n',
      'atlas/decisions/superseded.md': [
        '---',
        'schema: 1',
        'id: "dec-old-1"',
        'status: "superseded"',
        'authority: "reviewed"',
        'project: "demo-app"',
        'title: "Old superseded decision"',
        '---',
        'Ruling: Do not include this.',
      ].join('\n') + '\n',
      'atlas/decisions/unreviewed.md': [
        '---',
        'schema: 1',
        'id: "dec-draft-1"',
        'status: "active"',
        'authority: "unreviewed"',
        'project: "demo-app"',
        'title: "Unreviewed draft decision"',
        '---',
        'Ruling: Do not include unreviewed drafts.',
      ].join('\n') + '\n',
      'atlas/decisions/other-project.md': [
        '---',
        'schema: 1',
        'id: "dec-other-1"',
        'status: "active"',
        'authority: "reviewed"',
        'project: "other-app"',
        'title: "Other project decision"',
        '---',
        'Ruling: Belongs to another project.',
      ].join('\n') + '\n',
      'sources/events/2026/12/chat.md': [
        '---',
        'status: "active"',
        'authority: "reviewed"',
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
    assert.ok(!md.includes('dec-old-1'));
    assert.ok(!md.includes('dec-draft-1'));
    assert.ok(!md.includes('dec-other-1'));
    assert.ok(!md.includes(RAW_SOURCE_SENTINEL));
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
