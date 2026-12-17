'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { scanDirectory, sanitizeForAgentJson } = require('../lib/lab/scanner');
const {
  detectRuntime,
  IMAGE_NAME,
  snapshotLocalDirectory,
  createPrivateSnapshotDir,
  inspectTarget,
  openShell,
} = require('../lib/lab/container');
const { formatTerminalReport } = require('../lib/lab/report');
const { parseLabArgs } = require('../lib/lab/cli');
const {
  REPORT_SCHEMA_VERSION,
  POLICY_VERSION,
  TREE_HASH_VERSION,
  isValidReceipt,
  hashCanonicalTree,
  buildContentIdentity,
  computeReceipt,
} = require('../lib/lab/identity');

const INDEX_JS = path.resolve(__dirname, '..', 'index.js');
const EXTRACT_PY = path.resolve(__dirname, '..', 'lib/lab/extract.py');

function tempDir(prefix = '00lab-intake-test-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  fs.chmodSync(dir, 0o700);
  return dir;
}

function writeFiles(root, map) {
  for (const [rel, content] of Object.entries(map)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
}

function runCli(args, options = {}) {
  return spawnSync(
    process.execPath,
    ['--no-warnings=ExperimentalWarning', INDEX_JS, 'lab', ...args],
    { encoding: 'utf8', ...options },
  );
}

function labResources(runtime, kind, pid = process.pid) {
  const command = kind === 'volumes' ? ['volume', 'ls', '-q'] : ['ps', '-aq'];
  const result = spawnSync(runtime, [...command, '--filter', `name=00lab-${pid}-`], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim();
}

function startContainerGitServer(runtime, bareRepoDir, options = {}) {
  const name = `00lab-test-gitsrv-${process.pid}-${Date.now().toString(36)}`;
  const failSecond = options.failSecondClone ? '1' : '0';
  const pyServer = `
import http.server, os, subprocess, sys
from urllib.parse import urlsplit

FAIL_SECOND = os.environ.get('FAIL_SECOND') == '1'
clones = 0

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def handle_git(self):
        global clones
        parsed = urlsplit(self.path)
        if parsed.path == '/_stats':
            body = str(clones).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if parsed.path.endswith('/info/refs'):
            clones += 1
            if FAIL_SECOND and clones > 1:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'second clone forbidden')
                return
        length = int(self.headers.get('Content-Length', '0') or '0')
        body = self.rfile.read(length) if length > 0 else b''
        env = dict(os.environ)
        env.update({
            'GIT_PROJECT_ROOT': '/srv',
            'GIT_HTTP_EXPORT_ALL': '1',
            'PATH_INFO': parsed.path,
            'QUERY_STRING': parsed.query,
            'REQUEST_METHOD': self.command,
            'CONTENT_TYPE': self.headers.get('Content-Type', ''),
            'CONTENT_LENGTH': str(len(body)),
            'GIT_CONFIG_COUNT': '2',
            'GIT_CONFIG_KEY_0': 'safe.directory',
            'GIT_CONFIG_VALUE_0': '*',
            'GIT_CONFIG_KEY_1': 'http.uploadpack',
            'GIT_CONFIG_VALUE_1': 'true',
        })
        proc = subprocess.run(['/usr/lib/git-core/git-http-backend'], input=body, capture_output=True, env=env)
        raw = proc.stdout
        sep = b'\\r\\n\\r\\n' if b'\\r\\n\\r\\n' in raw else b'\\n\\n'
        hdr_bytes, resp_body = raw.split(sep, 1) if sep in raw else (b'', raw)
        status = 200
        headers = []
        for line in hdr_bytes.decode('latin1').splitlines():
            if ':' not in line:
                continue
            k, v = line.split(':', 1)
            k, v = k.strip(), v.strip()
            if k.lower() == 'status':
                status = int(v.split()[0])
            else:
                headers.append((k, v))
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header('Content-Length', str(len(resp_body)))
        self.end_headers()
        self.wfile.write(resp_body)
    do_GET = handle_git
    do_POST = handle_git

http.server.HTTPServer(('0.0.0.0', 8080), Handler).serve_forever()
`;

  const start = spawnSync(runtime, [
    'run', '-d', '--rm',
    '--name', name,
    '--network', 'bridge',
    '-e', `FAIL_SECOND=${failSecond}`,
    '-v', `${bareRepoDir}:/srv/repo.git:ro`,
    IMAGE_NAME,
    'python3', '-c', pyServer,
  ], { encoding: 'utf8', timeout: 15_000 });
  if (start.status !== 0) {
    throw new Error(`Failed to start disposable test git server: ${start.stderr}`);
  }

  const ipRes = spawnSync(runtime, [
    'inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', name,
  ], { encoding: 'utf8', timeout: 5_000 });
  const ip = ipRes.status === 0 ? ipRes.stdout.trim() : '';
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) {
    spawnSync(runtime, ['rm', '-f', name], { stdio: 'ignore', timeout: 10_000 });
    throw new Error('Could not determine container bridge IP for disposable test git server.');
  }

  // Wait briefly until the HTTP server inside the container responds to /_stats
  const waitRes = spawnSync(runtime, [
    'exec', name, 'python3', '-c',
    'import time, urllib.request\nfor _ in range(40):\n try:\n  urllib.request.urlopen("http://127.0.0.1:8080/_stats", timeout=0.5).read(); break\n except Exception: time.sleep(0.05)\n',
  ], { encoding: 'utf8', timeout: 10_000 });
  if (waitRes.status !== 0) {
    spawnSync(runtime, ['rm', '-f', name], { stdio: 'ignore', timeout: 10_000 });
    throw new Error('Disposable test git server failed to become ready.');
  }

  return {
    url: `http://${ip}:8080/repo.git`,
    getCloneCount() {
      const r = spawnSync(runtime, [
        'exec', name, 'python3', '-c',
        'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:8080/_stats", timeout=2).read().decode())',
      ], { encoding: 'utf8', timeout: 5_000 });
      assert.equal(r.status, 0, r.stderr);
      return Number(r.stdout.trim());
    },
    close() {
      spawnSync(runtime, ['rm', '-f', name], { stdio: 'ignore', timeout: 10_000 });
    },
  };
}

test('canonical tree hash detects changed bytes at same path, executable bit, empty dirs, supplied .git, and stays stable on repeat', async () => {
  const dir = tempDir();
  try {
    writeFiles(dir, {
      'README.md': '# Sample\n',
      'bin/tool.sh': '#!/bin/sh\necho ok\n',
      'a-b.txt': 'hyphen\n',
      'a/c.txt': 'slash\n',
    });
    fs.mkdirSync(path.join(dir, 'empty-dir'));
    fs.chmodSync(path.join(dir, 'bin/tool.sh'), 0o644);

    // Stable repeat on identical directory
    const r1 = await inspectTarget(dir, { noContainer: true });
    const r2 = await inspectTarget(dir, { noContainer: true });
    assert.equal(r1.schema, REPORT_SCHEMA_VERSION);
    assert.equal(r1.policy_version, POLICY_VERSION);
    assert.equal(r1.verdict, 'CLEAN');
    assert.equal(r1.coverage_complete, true);
    assert.equal(r1.content_identity.source_type, 'directory');
    assert.equal(r1.content_identity.tree_version, TREE_HASH_VERSION);
    assert.equal(r1.content_identity.empty_dirs, 1);
    assert.ok(isValidReceipt(r1.receipt));
    assert.equal(r1.content_identity.tree_sha256, r2.content_identity.tree_sha256);
    assert.equal(r1.receipt, r2.receipt);

    // Changing 1 byte at the same path changes tree_sha256 & receipt, while target_sha256 stays path-based
    const j1 = sanitizeForAgentJson(r1);
    fs.writeFileSync(path.join(dir, 'README.md'), '# Sample!\n');
    const rChanged = await inspectTarget(dir, { noContainer: true });
    const jChanged = sanitizeForAgentJson(rChanged);
    assert.equal(jChanged.target_sha256, j1.target_sha256, 'legacy target_sha256 remains path identifier');
    assert.notEqual(rChanged.content_identity.tree_sha256, r1.content_identity.tree_sha256);
    assert.notEqual(rChanged.receipt, r1.receipt);

    // Restoring file content restores identical receipt
    fs.writeFileSync(path.join(dir, 'README.md'), '# Sample\n');
    const rRestored = await inspectTarget(dir, { noContainer: true });
    assert.equal(rRestored.receipt, r1.receipt);

    // Changing executable bit changes tree_sha256 & receipt
    fs.chmodSync(path.join(dir, 'bin/tool.sh'), 0o755);
    const rExec = await inspectTarget(dir, { noContainer: true });
    assert.notEqual(rExec.content_identity.tree_sha256, r1.content_identity.tree_sha256);
    assert.notEqual(rExec.receipt, r1.receipt);

    // Removing empty dir changes tree_sha256 & receipt
    fs.rmdirSync(path.join(dir, 'empty-dir'));
    const rNoEmpty = await inspectTarget(dir, { noContainer: true });
    assert.equal(rNoEmpty.content_identity.empty_dirs, 0);
    assert.notEqual(rNoEmpty.content_identity.tree_sha256, rExec.content_identity.tree_sha256);
    assert.notEqual(rNoEmpty.receipt, rExec.receipt);

    // Supplied .git payload is included in canonical tree hash (not ignored)
    writeFiles(dir, { '.git/HEAD': 'ref: refs/heads/main\n' });
    const rWithGit = await inspectTarget(dir, { noContainer: true });
    assert.notEqual(rWithGit.content_identity.tree_sha256, rNoEmpty.content_identity.tree_sha256);
    assert.notEqual(rWithGit.receipt, rNoEmpty.receipt);

    // Non-config/non-hook payload inside supplied .git is scanned (no silent pass for unknown binary)
    fs.writeFileSync(path.join(dir, '.git/index'), Buffer.from([0x44, 0x49, 0x52, 0x43, 0x00, 0x00, 0x00, 0x02]));
    const rWithGitBin = await inspectTarget(dir, { noContainer: true });
    assert.equal(rWithGitBin.verdict, 'INCOMPLETE');
    assert.equal(rWithGitBin.coverage_complete, false);
    assert.ok(rWithGitBin.coverage_gaps.some(g => g.kind === 'opaque_binary'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('executable bit is preserved through zip and tar extraction while stripping special permissions and duplicate entries fail closed', async () => {
  const dir = tempDir();
  try {
    const zipA = path.join(dir, 'a.zip');
    const zipB = path.join(dir, 'b.zip');
    const tarA = path.join(dir, 'a.tar.gz');
    const dupZip = path.join(dir, 'dup.zip');
    const dupTar = path.join(dir, 'dup.tar');

    const mk = spawnSync('python3', ['-c', `
import zipfile, tarfile, io, stat

# zipA: stored compression with setuid+exec file (0o4755 -> 0o755) and setgid+non-exec file (0o2666 -> 0o644)
with zipfile.ZipFile(${JSON.stringify(zipA)}, 'w', compression=zipfile.ZIP_STORED) as z:
    zi1 = zipfile.ZipInfo('run.sh')
    zi1.create_system = 3
    zi1.external_attr = (stat.S_IFREG | 0o4755) << 16
    z.writestr(zi1, '#!/bin/sh\\necho ok\\n')
    zi2 = zipfile.ZipInfo('note.txt')
    zi2.create_system = 3
    zi2.external_attr = (stat.S_IFREG | 0o2666) << 16
    z.writestr(zi2, 'hello\\n')

# zipB: same files & perms, deflated compression -> identical tree_sha256, DIFFERENT archive_sha256 & receipt
with zipfile.ZipFile(${JSON.stringify(zipB)}, 'w', compression=zipfile.ZIP_DEFLATED) as z:
    zi1 = zipfile.ZipInfo('run.sh')
    zi1.create_system = 3
    zi1.external_attr = (stat.S_IFREG | 0o755) << 16
    z.writestr(zi1, '#!/bin/sh\\necho ok\\n')
    zi2 = zipfile.ZipInfo('note.txt')
    zi2.create_system = 3
    zi2.external_attr = (stat.S_IFREG | 0o644) << 16
    z.writestr(zi2, 'hello\\n')

# tarA: same files & perms with setuid/group-write bits to verify stripping
with tarfile.open(${JSON.stringify(tarA)}, 'w:gz') as t:
    d1 = b'#!/bin/sh\\necho ok\\n'
    ti1 = tarfile.TarInfo('run.sh')
    ti1.size = len(d1)
    ti1.mode = 0o4775
    t.addfile(ti1, io.BytesIO(d1))
    d2 = b'hello\\n'
    ti2 = tarfile.TarInfo('note.txt')
    ti2.size = len(d2)
    ti2.mode = 0o2666
    t.addfile(ti2, io.BytesIO(d2))

# dupZip: duplicate member path
with zipfile.ZipFile(${JSON.stringify(dupZip)}, 'w') as z:
    z.writestr('same.txt', 'first')
    z.writestr('./same.txt', 'second')

# dupTar: duplicate member path
with tarfile.open(${JSON.stringify(dupTar)}, 'w') as t:
    for name, body in [('same.txt', b'first'), ('./same.txt', b'second')]:
        ti = tarfile.TarInfo(name)
        ti.size = len(body)
        t.addfile(ti, io.BytesIO(body))
`], { encoding: 'utf8' });
    assert.equal(mk.status, 0, mk.stderr);

    // Direct extract.py check: exec preserved, special bits stripped, archive_sha256 returned
    const outZip = path.join(dir, 'out-zip');
    const extRes = spawnSync('python3', [EXTRACT_PY, zipA, outZip], { encoding: 'utf8' });
    assert.equal(extRes.status, 0, extRes.stderr);
    const extJson = JSON.parse(extRes.stdout.trim());
    assert.match(extJson.archive_sha256, /^[0-9a-f]{64}$/);
    assert.equal(extJson.archive_bytes, fs.statSync(zipA).size);
    assert.equal(fs.statSync(path.join(outZip, 'run.sh')).mode & 0o7777, 0o755);
    assert.equal(fs.statSync(path.join(outZip, 'note.txt')).mode & 0o7777, 0o644);

    // Archive identity binding: same unpacked tree -> identical tree_sha256, DIFFERENT archive_sha256 & receipt
    const repZipA = await inspectTarget(zipA, { noContainer: true });
    const repZipB = await inspectTarget(zipB, { noContainer: true });
    const repTarA = await inspectTarget(tarA, { noContainer: true });
    assert.equal(repZipA.verdict, 'CLEAN');
    assert.equal(repZipB.verdict, 'CLEAN');
    assert.equal(repTarA.verdict, 'CLEAN');
    assert.equal(repZipA.content_identity.tree_sha256, repZipB.content_identity.tree_sha256);
    assert.equal(repZipA.content_identity.tree_sha256, repTarA.content_identity.tree_sha256);
    assert.notEqual(repZipA.content_identity.archive_sha256, repZipB.content_identity.archive_sha256);
    assert.notEqual(repZipA.receipt, repZipB.receipt);
    assert.notEqual(repZipA.receipt, repTarA.receipt);
    assert.equal(repZipA.content_identity.archive_format, 'zip');
    assert.equal(repTarA.content_identity.archive_format, 'tar');

    // Duplicate members fail closed
    await assert.rejects(() => inspectTarget(dupZip, { noContainer: true }), /duplicate or colliding/);
    await assert.rejects(() => inspectTarget(dupTar, { noContainer: true }), /duplicate or colliding/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('symlinks fail closed in canonical tree hashing and local snapshot, and never silently pass scanDirectory', async () => {
  const dir = tempDir();
  try {
    writeFiles(dir, { 'hello.txt': 'ok\n' });
    fs.symlinkSync('hello.txt', path.join(dir, 'link.txt'));

    assert.throws(() => hashCanonicalTree(dir), err => err.code === 'tree_symlink_refused');
    await assert.rejects(() => inspectTarget(dir, { noContainer: true }), /symbolic link refused/);

    // Direct scanDirectory records symlink gap and refuses CLEAN
    const direct = scanDirectory(dir);
    assert.equal(direct.verdict, 'INCOMPLETE');
    assert.equal(direct.coverage_complete, false);
    assert.equal(direct.receipt, null);
    assert.ok(direct.coverage_gaps.some(g => g.kind === 'symlink_uninspected'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI exit codes and precedence: CLEAN 0, error 1, HIGH_RISK 2, CAUTION 3, INCOMPLETE 4; raw names hidden in JSON and terminal escaped', () => {
  const dir = tempDir();
  try {
    const cleanDir = path.join(dir, 'clean');
    const cautionDir = path.join(dir, 'caution');
    const incompleteDir = path.join(dir, 'incomplete');
    const highWithGapDir = path.join(dir, 'high-gap');
    const secretFile = 'SECRET_ATTACKER_PATH_\x1b[31mFAKE\x1b[0m.js';

    writeFiles(cleanDir, { 'README.md': '# Clean\n', 'app.js': 'console.log(1);\n' });
    writeFiles(cautionDir, { [secretFile]: 'const x = eval("1+1");\n' });
    writeFiles(incompleteDir, {
      'medium.js': 'const x = eval("1+1");\n',
      'doc.pdf': '%PDF-1.7\n%\xe2\xe3\xcf\xd3\n',
    });
    writeFiles(highWithGapDir, {
      'package.json': JSON.stringify({ name: 'bad', scripts: { postinstall: 'echo pwn' } }),
      'doc.pdf': '%PDF-1.7\n%\xe2\xe3\xcf\xd3\n',
    });

    // CLEAN -> 0
    const resClean = runCli(['inspect', cleanDir, '--no-container', '--json']);
    assert.equal(resClean.status, 0, resClean.stderr);
    const jClean = JSON.parse(resClean.stdout);
    assert.equal(jClean.schema, REPORT_SCHEMA_VERSION);
    assert.equal(jClean.policy_version, POLICY_VERSION);
    assert.equal(jClean.verdict, 'CLEAN');
    assert.equal(jClean.coverage_complete, true);
    assert.ok(isValidReceipt(jClean.receipt));
    assert.match(jClean.content_identity.tree_sha256, /^[0-9a-f]{64}$/);
    assert.ok(jClean.target_sha256);

    // CAUTION (medium only, complete coverage) -> 3; attacker filename hidden in --json
    const resCaution = runCli(['inspect', cautionDir, '--no-container', '--json']);
    assert.equal(resCaution.status, 3, resCaution.stderr);
    assert.equal(resCaution.stdout.includes('SECRET_ATTACKER_PATH'), false);
    assert.equal(resCaution.stdout.includes('\x1b'), false);
    const jCaution = JSON.parse(resCaution.stdout);
    assert.equal(jCaution.verdict, 'CAUTION');
    assert.equal(jCaution.coverage_complete, true);
    assert.equal(jCaution.counts.medium, 1);
    assert.ok(jCaution.findings[0].file_sha256);

    // INCOMPLETE (gaps win over medium!) -> 4
    const resInc = runCli(['inspect', incompleteDir, '--no-container', '--json']);
    assert.equal(resInc.status, 4, resInc.stderr);
    const jInc = JSON.parse(resInc.stdout);
    assert.equal(jInc.verdict, 'INCOMPLETE');
    assert.equal(jInc.coverage_complete, false);
    assert.equal(jInc.counts.medium, 1);
    assert.equal(jInc.coverage_gaps_total, 1);

    // HIGH_RISK wins over gaps -> 2, and coverage_complete is reported independently as false
    const resHigh = runCli(['inspect', highWithGapDir, '--no-container', '--json']);
    assert.equal(resHigh.status, 2, resHigh.stderr);
    const jHigh = JSON.parse(resHigh.stdout);
    assert.equal(jHigh.verdict, 'HIGH_RISK');
    assert.equal(jHigh.coverage_complete, false);
    assert.equal(jHigh.counts.high, 1);
    assert.equal(jHigh.coverage_gaps_total, 1);

    // Terminal output reports schema, policy, independent coverage, full content identity, and usable receipt
    const resTerm = runCli(['inspect', cleanDir, '--no-container']);
    assert.equal(resTerm.status, 0, resTerm.stderr);
    assert.match(resTerm.stdout, /Schema:\s+v3 \(policy: lab-policy-v1\)/);
    assert.match(resTerm.stdout, /Coverage:\s+complete \(0 gaps\)/);
    assert.match(resTerm.stdout, /Identity:\s+tree-v1 sha256:[0-9a-f]{64}/);
    assert.match(resTerm.stdout, /Receipt:\s+labv1:sha256:[0-9a-f]{64}/);

    // Terminal format for HIGH_RISK with gap shows INCOMPLETE coverage independently
    const termHigh = formatTerminalReport({ ...jHigh, target: highWithGapDir });
    assert.match(termHigh, /\[HIGH RISK\]/);
    assert.match(termHigh, /Coverage:\s+INCOMPLETE \(1 gaps\)/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('strict CLI parsing rejects missing values, duplicate options, malformed receipts, --expect + --net, unknown flags, and extra positionals', () => {
  const validReceipt = `labv1:sha256:${'a'.repeat(64)}`;
  const invalidCases = [
    ['inspect'],
    ['inspect', 'a', 'b'],
    ['inspect', 'a', '--json', '--json'],
    ['inspect', 'a', '--no-container', '--no-container'],
    ['inspect', 'a', '--expect', validReceipt],
    ['inspect', 'a', '-x'],
    ['inspect', 'a', '--json=true'],
    ['shell'],
    ['shell', 'a', 'b'],
    ['shell', 'a', '--expect'],
    ['shell', 'a', '--expect='],
    ['shell', 'a', '--expect', '--net'],
    ['shell', 'a', '--expect', 'not-a-receipt'],
    ['shell', 'a', '--expect', `labv1:sha256:${'A'.repeat(64)}`],
    ['shell', 'a', '--expect', `labv1:sha256:${'a'.repeat(63)}`],
    ['shell', 'a', '--expect', validReceipt, '--expect', validReceipt],
    ['shell', 'a', `--expect=${validReceipt}`, '--expect', validReceipt],
    ['shell', 'a', '--expect', validReceipt, '--net'],
    ['shell', 'a', '--net', '--net'],
    ['shell', 'a', '-n'],
    ['check', 'unexpected-arg'],
    ['bogus-cmd'],
  ];

  for (const argv of invalidCases) {
    const res = runCli(argv);
    assert.equal(res.status, 1, `Expected exit 1 for args: ${JSON.stringify(argv)}, got ${res.status} (stderr: ${res.stderr})`);
  }

  // Valid parse cases
  const p1 = parseLabArgs(['./dir', '--expect', validReceipt], 'shell');
  assert.equal(p1.flags.expect, validReceipt);
  assert.deepEqual(p1.positionals, ['./dir']);

  const p2 = parseLabArgs([`--expect=${validReceipt}`, './dir'], 'shell');
  assert.equal(p2.flags.expect, validReceipt);
  assert.deepEqual(p2.positionals, ['./dir']);
});

test('live Docker verified shell succeeds on matching CLEAN dir/archive, preserves unverified label, refuses on drift/non-CLEAN, and cleans up volumes', async t => {
  const runtime = detectRuntime();
  if (!runtime) {
    t.skip('No Docker/Podman runtime available');
    return;
  }

  const dir = tempDir();
  try {
    const proj = path.join(dir, 'proj');
    writeFiles(proj, {
      'README.md': '# Verified Project\n',
      'bin/run.sh': '#!/bin/sh\necho VERIFIED_EXEC_OK\n',
    });
    fs.chmodSync(path.join(proj, 'bin/run.sh'), 0o755);

    const beforeVols = labResources(runtime, 'volumes');
    const beforeCtrs = labResources(runtime, 'containers');

    // 1. Inspect via container and --no-container produce identical receipts for same directory
    const containerRep = await inspectTarget(proj, { runtime });
    const localRep = await inspectTarget(proj, { noContainer: true });
    assert.equal(containerRep.verdict, 'CLEAN');
    assert.equal(containerRep.coverage_complete, true);
    assert.equal(containerRep.receipt, localRep.receipt);

    // 2. Unverified shell stays compatible and labels [UNVERIFIED]
    const unverifiedRes = runCli(['shell', proj], { input: 'echo UNVERIFIED_RAN && pwd\n' });
    assert.equal(unverifiedRes.status, 0, unverifiedRes.stderr);
    assert.match(unverifiedRes.stderr, /\[UNVERIFIED\]/);
    assert.match(unverifiedRes.stdout, /UNVERIFIED_RAN/);
    assert.match(unverifiedRes.stdout, /\/work\/repo/);

    // 3. Verified shell on matching CLEAN directory succeeds on staged volume with exec bit preserved and network off
    const verifiedRes = runCli(
      ['shell', proj, '--expect', containerRep.receipt],
      { input: 'test -x bin/run.sh && ./bin/run.sh && pwd\n' },
    );
    assert.equal(verifiedRes.status, 0, verifiedRes.stderr);
    assert.match(verifiedRes.stderr, /\[VERIFIED\]/);
    assert.match(verifiedRes.stdout, /VERIFIED_EXEC_OK/);

    // 4. Verified shell REFUSES when executable bit changes (shell never runs)
    fs.chmodSync(path.join(proj, 'bin/run.sh'), 0o644);
    const execDriftRes = runCli(
      ['shell', proj, '--expect', containerRep.receipt],
      { input: 'echo SHOULD_NEVER_RUN\n' },
    );
    assert.equal(execDriftRes.status, 1);
    assert.equal(execDriftRes.stdout.includes('SHOULD_NEVER_RUN'), false);
    assert.match(execDriftRes.stderr, /VERIFICATION FAILED/);
    assert.equal(labResources(runtime, 'volumes', execDriftRes.pid), '', 'Exec-drift refusal must remove ephemeral volume');
    assert.equal(labResources(runtime, 'containers', execDriftRes.pid), '', 'Exec-drift refusal must remove containers');
    fs.chmodSync(path.join(proj, 'bin/run.sh'), 0o755);

    // 5. Verified shell REFUSES when file bytes change at same path (shell never runs) and removes ephemeral volume
    fs.writeFileSync(path.join(proj, 'README.md'), '# Tampered\n');
    const byteDriftRes = runCli(
      ['shell', proj, '--expect', containerRep.receipt],
      { input: 'echo SHOULD_NEVER_RUN\n' },
    );
    assert.equal(byteDriftRes.status, 1);
    assert.equal(byteDriftRes.stdout.includes('SHOULD_NEVER_RUN'), false);
    assert.match(byteDriftRes.stderr, /VERIFICATION FAILED/);
    assert.equal(labResources(runtime, 'volumes', byteDriftRes.pid), '', 'Byte-drift refusal must remove ephemeral volume');
    assert.equal(labResources(runtime, 'containers', byteDriftRes.pid), '', 'Byte-drift refusal must remove containers');

    // In-process mismatch check confirms structured refusal + verified volume removal
    const directMismatch = await openShell(proj, { runtime, expect: containerRep.receipt });
    assert.equal(directMismatch.state, 'refused');
    assert.equal(directMismatch.reason, 'receipt_mismatch');
    assert.equal(directMismatch.volume_removed, true);
    assert.equal(labResources(runtime, 'volumes'), beforeVols, 'In-process receipt mismatch must remove ephemeral volume');
    assert.equal(labResources(runtime, 'containers'), beforeCtrs, 'In-process receipt mismatch must remove containers');

    // 6. Verified shell REFUSES on CAUTION, INCOMPLETE, and HIGH_RISK even with their matching receipts
    const cautionDir = path.join(dir, 'caution');
    writeFiles(cautionDir, { 'app.js': 'eval("1+1");\n' });
    const cautionRep = await inspectTarget(cautionDir, { runtime });
    assert.equal(cautionRep.verdict, 'CAUTION');
    const cautionShell = runCli(['shell', cautionDir, '--expect', cautionRep.receipt], { input: 'echo SHOULD_NEVER_RUN\n' });
    assert.equal(cautionShell.status, 3);
    assert.equal(cautionShell.stdout.includes('SHOULD_NEVER_RUN'), false);
    assert.equal(labResources(runtime, 'volumes', cautionShell.pid), '', 'CAUTION refusal must remove ephemeral volume');

    const gapDir = path.join(dir, 'gap');
    writeFiles(gapDir, { 'doc.pdf': '%PDF-1.7\n%\xe2\xe3\xcf\xd3\n' });
    const gapRep = await inspectTarget(gapDir, { runtime });
    assert.equal(gapRep.verdict, 'INCOMPLETE');
    const gapShell = runCli(['shell', gapDir, '--expect', gapRep.receipt], { input: 'echo SHOULD_NEVER_RUN\n' });
    assert.equal(gapShell.status, 4);
    assert.equal(gapShell.stdout.includes('SHOULD_NEVER_RUN'), false);
    assert.equal(labResources(runtime, 'volumes', gapShell.pid), '', 'INCOMPLETE refusal must remove ephemeral volume');

    const highDir = path.join(dir, 'high');
    writeFiles(highDir, { 'package.json': JSON.stringify({ name: 'bad', scripts: { postinstall: 'echo pwn' } }) });
    const highRep = await inspectTarget(highDir, { runtime });
    assert.equal(highRep.verdict, 'HIGH_RISK');
    const highShell = runCli(['shell', highDir, '--expect', highRep.receipt], { input: 'echo SHOULD_NEVER_RUN\n' });
    assert.equal(highShell.status, 2);
    assert.equal(highShell.stdout.includes('SHOULD_NEVER_RUN'), false);
    assert.equal(labResources(runtime, 'volumes', highShell.pid), '', 'HIGH_RISK refusal must remove ephemeral volume');

    // 7. Archive verified shell succeeds on matching archive and refuses repacked archive with identical files
    const zip1 = path.join(dir, 'clean1.zip');
    const zip2 = path.join(dir, 'clean2.zip');
    const mk = spawnSync('python3', ['-c', `
import zipfile
with zipfile.ZipFile(${JSON.stringify(zip1)}, 'w', compression=zipfile.ZIP_STORED) as z:
    z.writestr('hello.txt', 'hello archive\\n')
with zipfile.ZipFile(${JSON.stringify(zip2)}, 'w', compression=zipfile.ZIP_DEFLATED) as z:
    z.writestr('hello.txt', 'hello archive\\n')
`], { encoding: 'utf8' });
    assert.equal(mk.status, 0, mk.stderr);

    const zip1Rep = await inspectTarget(zip1, { runtime });
    assert.equal(zip1Rep.verdict, 'CLEAN');
    const zipOk = runCli(['shell', zip1, '--expect', zip1Rep.receipt], { input: 'cat hello.txt\n' });
    assert.equal(zipOk.status, 0, zipOk.stderr);
    assert.match(zipOk.stdout, /hello archive/);

    const zipMismatch = runCli(['shell', zip2, '--expect', zip1Rep.receipt], { input: 'echo SHOULD_NEVER_RUN\n' });
    assert.equal(zipMismatch.status, 1);
    assert.equal(zipMismatch.stdout.includes('SHOULD_NEVER_RUN'), false);
    assert.equal(labResources(runtime, 'volumes', zipMismatch.pid), '', 'Archive mismatch refusal must remove ephemeral volume');
    assert.equal(labResources(runtime, 'containers', zipMismatch.pid), '', 'Archive mismatch refusal must remove containers');

    // 8. Timeout during verified shell fails closed and cleans up volume
    await assert.rejects(
      () => openShell(zip1, { runtime, expect: zip1Rep.receipt, timeoutMs: 25 }),
      /timed out|failed/,
    );

    assert.equal(labResources(runtime, 'volumes'), beforeVols, 'Zero leaked 00lab-* volumes');
    assert.equal(labResources(runtime, 'containers'), beforeCtrs, 'Zero leaked 00lab-* containers');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('live Docker real Git clone is repeatable, binds commit+tree, stages once, removes generated .git before verified shell, and refuses new revisions', async t => {
  const runtime = detectRuntime();
  if (!runtime) {
    t.skip('No Docker/Podman runtime available');
    return;
  }

  const dir = tempDir();
  const workRepo = path.join(dir, 'work');
  const bareRepo = path.join(dir, 'bare.git');
  let server = null;

  try {
    fs.mkdirSync(workRepo);
    const git = (cwd, args) => {
      const r = spawnSync('git', args, {
        cwd,
        encoding: 'utf8',
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: 'Test',
          GIT_AUTHOR_EMAIL: 'test@example.test',
          GIT_COMMITTER_NAME: 'Test',
          GIT_COMMITTER_EMAIL: 'test@example.test',
        },
      });
      assert.equal(r.status, 0, `git ${args.join(' ')} failed: ${r.stderr}`);
      return r.stdout.trim();
    };

    git(workRepo, ['init', '-b', 'main']);
    writeFiles(workRepo, {
      'README.md': '# Real Git Clone Test\n',
      'bin/run.sh': '#!/bin/sh\necho GIT_EXEC_OK\n',
    });
    fs.chmodSync(path.join(workRepo, 'bin/run.sh'), 0o755);
    git(workRepo, ['add', '.']);
    git(workRepo, ['commit', '-m', 'initial commit']);
    const expectedCommit1 = git(workRepo, ['rev-parse', 'HEAD']);
    const expectedTree1 = git(workRepo, ['rev-parse', 'HEAD^{tree}']);

    git(dir, ['clone', '--bare', workRepo, bareRepo]);
    fs.chmodSync(dir, 0o755);
    spawnSync('chmod', ['-R', 'a+rX', bareRepo]);

    const beforeVols = labResources(runtime, 'volumes');
    const beforeCtrs = labResources(runtime, 'containers');

    // Start disposable Smart HTTP Git server container on Docker bridge
    server = startContainerGitServer(runtime, bareRepo);

    // 1. Real Git clone inspect is repeatable with exact commit & tree binding
    const rep1 = await inspectTarget(server.url, { runtime, timeoutMs: 30_000 });
    const rep2 = await inspectTarget(server.url, { runtime, timeoutMs: 30_000 });
    assert.equal(rep1.verdict, 'CLEAN');
    assert.equal(rep1.coverage_complete, true);
    assert.equal(rep1.content_identity.source_type, 'git_url');
    assert.equal(rep1.content_identity.git_commit, expectedCommit1);
    assert.equal(rep1.content_identity.git_tree, expectedTree1);
    assert.equal(rep1.content_identity.tree_sha256, rep2.content_identity.tree_sha256);
    assert.equal(rep1.receipt, rep2.receipt);

    // 2. Verified shell stages ONCE (single HTTP clone!) and removes generated .git before verified shell starts
    server.close();
    server = startContainerGitServer(runtime, bareRepo, { failSecondClone: true });

    const shellOk = runCli(
      ['shell', server.url, '--expect', rep1.receipt],
      { input: 'test ! -e .git && test -x bin/run.sh && ./bin/run.sh\n' },
    );
    assert.equal(shellOk.status, 0, shellOk.stderr);
    assert.match(shellOk.stderr, /\[VERIFIED\]/);
    assert.match(shellOk.stdout, /GIT_EXEC_OK/);
    assert.equal(server.getCloneCount(), 1, 'Verified shell must stage once and never re-fetch after verification');

    // 3. Push an empty commit (same git_tree and tree_sha256, NEW git_commit!) -> old receipt MUST be refused!
    server.close();
    git(workRepo, ['commit', '--allow-empty', '-m', 'second commit same tree']);
    const expectedCommit2 = git(workRepo, ['rev-parse', 'HEAD']);
    assert.notEqual(expectedCommit2, expectedCommit1);
    git(workRepo, ['push', bareRepo, 'main']);
    spawnSync('chmod', ['-R', 'a+rX', bareRepo]);

    server = startContainerGitServer(runtime, bareRepo);
    const shellOldReceipt = runCli(
      ['shell', server.url, '--expect', rep1.receipt],
      { input: 'echo SHOULD_NEVER_RUN\n' },
    );
    assert.equal(shellOldReceipt.status, 1);
    assert.equal(shellOldReceipt.stdout.includes('SHOULD_NEVER_RUN'), false);
    assert.match(shellOldReceipt.stderr, /VERIFICATION FAILED/);
    assert.equal(labResources(runtime, 'volumes', shellOldReceipt.pid), '', 'Git commit mismatch refusal must remove ephemeral volume');
    assert.equal(labResources(runtime, 'containers', shellOldReceipt.pid), '', 'Git commit mismatch refusal must remove containers');

    // New inspect matches new commit and produces a distinct receipt
    const repNew = await inspectTarget(server.url, { runtime, timeoutMs: 30_000 });
    assert.equal(repNew.content_identity.git_commit, expectedCommit2);
    assert.equal(repNew.content_identity.git_tree, expectedTree1);
    assert.equal(repNew.content_identity.tree_sha256, rep1.content_identity.tree_sha256);
    assert.notEqual(repNew.receipt, rep1.receipt);

    // 4. Unverified shell on git URL stays compatible (keeps .git and labels [UNVERIFIED])
    const unverifiedGitShell = runCli(
      ['shell', server.url],
      { input: 'test -d .git && echo UNVERIFIED_GIT_OK\n' },
    );
    assert.equal(unverifiedGitShell.status, 0, unverifiedGitShell.stderr);
    assert.match(unverifiedGitShell.stderr, /\[UNVERIFIED\]/);
    assert.match(unverifiedGitShell.stdout, /UNVERIFIED_GIT_OK/);

    server.close();
    server = null;

    assert.equal(labResources(runtime, 'volumes'), beforeVols, 'Zero leaked 00lab-* volumes');
    assert.equal(labResources(runtime, 'containers'), beforeCtrs, 'Zero leaked 00lab-* containers');
  } finally {
    if (server) server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('receipt binds policy version and source kind independently of tree digest', () => {
  const tree = {
    tree_version: TREE_HASH_VERSION,
    tree_sha256: '1'.repeat(64),
    files: 1,
    dirs: 0,
    empty_dirs: 0,
    total_bytes: 5,
  };
  const dirId = buildContentIdentity({ source_type: 'directory' }, tree);
  const archId = buildContentIdentity({
    source_type: 'archive',
    archive_format: 'zip',
    archive_sha256: '2'.repeat(64),
    archive_bytes: 100,
  }, tree);
  const gitId = buildContentIdentity({
    source_type: 'git_url',
    git_commit: 'a'.repeat(40),
    git_tree: 'b'.repeat(40),
  }, tree);

  const rDir = computeReceipt(dirId, POLICY_VERSION);
  const rDirV2 = computeReceipt(dirId, 'lab-policy-v2');
  const rArch = computeReceipt(archId, POLICY_VERSION);
  const rGit = computeReceipt(gitId, POLICY_VERSION);

  assert.ok(isValidReceipt(rDir));
  assert.notEqual(rDir, rDirV2);
  assert.notEqual(rDir, rArch);
  assert.notEqual(rDir, rGit);
  assert.notEqual(rArch, rGit);
});

test('ambiguous local backslash component names fail closed in both container and standalone paths without leaking raw paths', async () => {
  const runtime = detectRuntime();
  const dir = tempDir();
  try {
    const literalName = 'a\\SECRET_BACKSLASH_NAME.txt';
    fs.writeFileSync(path.join(dir, literalName), 'same bytes\n');

    assert.throws(() => hashCanonicalTree(dir), err => err.code === 'tree_ambiguous_path');

    await assert.rejects(
      () => inspectTarget(dir, { noContainer: true }),
      err => {
        assert.match(err.message, /ambiguous or invalid path/);
        assert.equal(err.message.includes('SECRET_BACKSLASH_NAME'), false);
        return true;
      },
    );

    if (runtime) {
      const beforeVols = labResources(runtime, 'volumes');
      const beforeCtrs = labResources(runtime, 'containers');
      await assert.rejects(
        () => inspectTarget(dir, { runtime }),
        err => {
          assert.match(err.message, /ambiguous or invalid path/);
          assert.equal(err.message.includes('SECRET_BACKSLASH_NAME'), false);
          return true;
        },
      );
      assert.equal(labResources(runtime, 'volumes'), beforeVols, 'Refused ambiguous-path inspect must remove ephemeral volume');
      assert.equal(labResources(runtime, 'containers'), beforeCtrs, 'Refused ambiguous-path inspect must leave zero containers');
    }

    // Moving to a nested directory succeeds cleanly with identical receipts across both paths
    fs.mkdirSync(path.join(dir, 'a'));
    fs.renameSync(path.join(dir, literalName), path.join(dir, 'a', 'b.txt'));
    const localRep = await inspectTarget(dir, { noContainer: true });
    assert.equal(localRep.verdict, 'CLEAN');
    assert.ok(isValidReceipt(localRep.receipt));
    if (runtime) {
      const containerRep = await inspectTarget(dir, { runtime });
      assert.equal(containerRep.verdict, 'CLEAN');
      assert.equal(containerRep.receipt, localRep.receipt);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('private snapshot rejects hardlinks, same-size and stat modifications during copy, quotas, keeps snapshots outside input, and does not suggest manual git clone', async () => {
  const runtime = detectRuntime();
  const dir = tempDir();
  try {
    // 1. Remote Git URL without container runtime fails closed and does NOT suggest manual host cloning
    await assert.rejects(
      () => inspectTarget('https://example.test/untrusted.git', { noContainer: true }),
      err => {
        assert.match(err.message, /requires Docker or Podman/);
        assert.equal(/clone manually/i.test(err.message), false, 'Must not suggest cloning manually outside Lab');
        return true;
      },
    );

    // 2. Hardlinked files fail closed in both --no-container and live container modes
    const hardlinkDir = path.join(dir, 'hardlink-proj');
    writeFiles(hardlinkDir, { 'orig.txt': 'hello hardlink\n' });
    fs.linkSync(path.join(hardlinkDir, 'orig.txt'), path.join(hardlinkDir, 'HARDLINK_ALIAS_SECRET.txt'));

    await assert.rejects(
      () => inspectTarget(hardlinkDir, { noContainer: true }),
      err => {
        assert.match(err.message, /hardlinked file refused/);
        assert.equal(err.message.includes('HARDLINK_ALIAS_SECRET'), false);
        return true;
      },
    );
    if (runtime) {
      const beforeVols = labResources(runtime, 'volumes');
      await assert.rejects(
        () => inspectTarget(hardlinkDir, { runtime }),
        err => {
          assert.match(err.message, /hardlinked file refused/);
          assert.equal(err.message.includes('HARDLINK_ALIAS_SECRET'), false);
          return true;
        },
      );
      assert.equal(labResources(runtime, 'volumes'), beforeVols);
    }

    // 3. Same-size modification during copy (even with preserved mtime) fails closed in snapshotLocalDirectory
    const raceDir = path.join(dir, 'race-proj');
    const raceFile = path.join(raceDir, 'SECRET_RACE_FILE.bin');
    const payloadA = Buffer.alloc(131_072, 0x41); // 128 KiB (> 1 read chunk)
    const payloadB = Buffer.alloc(131_072, 0x42);
    fs.mkdirSync(raceDir);
    fs.writeFileSync(raceFile, payloadA);
    const origStat = fs.statSync(raceFile);

    const raceDst = path.join(dir, 'race-dst');
    fs.mkdirSync(raceDst);
    const origReadSync = fs.readSync;
    let mutated = false;
    fs.readSync = function wrappedReadSync(fd, buffer, offset, length, position) {
      const res = origReadSync.call(fs, fd, buffer, offset, length, position);
      if (!mutated && res > 0 && position === 0) {
        mutated = true;
        // Overwrite with identical length and restore original atime/mtime to simulate same-tick same-size overwrite
        const wfd = fs.openSync(raceFile, 'r+');
        try {
          fs.writeSync(wfd, payloadB, 0, payloadB.length, 0);
        } finally {
          fs.closeSync(wfd);
        }
        fs.utimesSync(raceFile, origStat.atime, origStat.mtime);
      }
      return res;
    };
    try {
      assert.throws(
        () => snapshotLocalDirectory(raceDir, raceDst),
        err => {
          assert.match(err.message, /source file changed while snapshotting/);
          assert.equal(err.message.includes('SECRET_RACE_FILE'), false);
          return true;
        },
      );
    } finally {
      fs.readSync = origReadSync;
    }
    assert.equal(mutated, true);

    // 4. Mode-only stat change during copy fails closed
    const modeDst = path.join(dir, 'mode-dst');
    fs.mkdirSync(modeDst);
    let chmodded = false;
    fs.readSync = function wrappedModeReadSync(fd, buffer, offset, length, position) {
      const res = origReadSync.call(fs, fd, buffer, offset, length, position);
      if (!chmodded && res > 0 && position === 0) {
        chmodded = true;
        fs.chmodSync(raceFile, 0o755);
      }
      return res;
    };
    try {
      assert.throws(
        () => snapshotLocalDirectory(raceDir, modeDst),
        /source file changed while snapshotting/,
      );
    } finally {
      fs.readSync = origReadSync;
    }
    assert.equal(chmodded, true);

    // 5. Private snapshot stays strictly outside target even when TMPDIR points inside target
    const nestedTmpTarget = path.join(dir, 'with-inner-tmp');
    const innerTmp = path.join(nestedTmpTarget, 'inner-tmp');
    writeFiles(nestedTmpTarget, { 'hello.txt': 'ok\n' });
    fs.mkdirSync(innerTmp, { recursive: true });
    const prevTmpdir = process.env.TMPDIR;
    process.env.TMPDIR = innerTmp;
    let createdSnap = null;
    try {
      createdSnap = createPrivateSnapshotDir(nestedTmpTarget, '00lab-test-');
      assert.equal(
        fs.realpathSync(createdSnap).startsWith(fs.realpathSync(nestedTmpTarget) + path.sep),
        false,
        'Private snapshot must never be created inside target directory',
      );
      const rep = await inspectTarget(nestedTmpTarget, { noContainer: true });
      assert.equal(rep.verdict, 'CLEAN');
      assert.deepEqual(fs.readdirSync(innerTmp), [], 'No snapshot artifacts created inside target TMPDIR');
    } finally {
      if (createdSnap) fs.rmSync(createdSnap, { recursive: true, force: true });
      if (prevTmpdir === undefined) delete process.env.TMPDIR;
      else process.env.TMPDIR = prevTmpdir;
    }

    // 6. Quota error in snapshotLocalDirectory fails closed
    const bigDir = path.join(dir, 'quota-dir');
    writeFiles(bigDir, { 'a.txt': '1234567890' });
    await assert.rejects(
      () => inspectTarget(bigDir, { noContainer: true, limits: { maxBytes: 5 } }),
      /exceeds maximum staged size/,
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('archives reject ambiguous NUL ZIP orig_filename and refuse swapped symlinks without following them', async () => {
  const runtime = detectRuntime();
  const dir = tempDir();
  try {
    // 1. Crafted ZIP with embedded NUL in orig_filename (silently truncated by zipfile's info.filename)
    const nulZip = path.join(dir, 'nul-orig.zip');
    const mk = spawnSync('python3', ['-c', `
import io, zipfile
buf = io.BytesIO()
with zipfile.ZipFile(buf, 'w') as z:
    z.writestr('safe.txt_SECRET_NUL_PAYLOAD', 'hello\\n')
raw = buf.getvalue().replace(b'safe.txt_SECRET_NUL_PAYLOAD', b'safe.txt\\x00SECRET_NUL_PAYLOAD')
with open(${JSON.stringify(nulZip)}, 'wb') as fh:
    fh.write(raw)
`], { encoding: 'utf8' });
    assert.equal(mk.status, 0, mk.stderr);

    await assert.rejects(
      () => inspectTarget(nulZip, { noContainer: true }),
      err => {
        assert.match(err.message, /unsafe absolute or NUL member path/);
        assert.equal(err.message.includes('SECRET_NUL_PAYLOAD'), false);
        return true;
      },
    );

    if (runtime) {
      const beforeVols = labResources(runtime, 'volumes');
      const beforeCtrs = labResources(runtime, 'containers');
      await assert.rejects(
        () => inspectTarget(nulZip, { runtime }),
        err => {
          assert.match(err.message, /unsafe absolute or NUL member path/);
          assert.equal(err.message.includes('SECRET_NUL_PAYLOAD'), false);
          return true;
        },
      );
      assert.equal(labResources(runtime, 'volumes'), beforeVols);
      assert.equal(labResources(runtime, 'containers'), beforeCtrs);
    }

    // 2. Swapped symlink archive cannot be followed by container streaming or local extractor
    const realZip = path.join(dir, 'real.zip');
    const swapZip = path.join(dir, 'swap.zip');
    const mkReal = spawnSync('python3', ['-c', `
import zipfile
with zipfile.ZipFile(${JSON.stringify(realZip)}, 'w') as z:
    z.writestr('ok.txt', 'ok\\n')
`], { encoding: 'utf8' });
    assert.equal(mkReal.status, 0, mkReal.stderr);

    // Direct symlink archive is refused before staging
    fs.symlinkSync(realZip, swapZip);
    await assert.rejects(() => inspectTarget(swapZip, { noContainer: true }), /symbolic link refused/);
    if (runtime) {
      await assert.rejects(() => inspectTarget(swapZip, { runtime }), /symbolic link refused/);
    }

    // Simulated TOCTOU: path is a regular file at lstatSync, then swapped to a symlink right before openSync
    fs.unlinkSync(swapZip);
    fs.copyFileSync(realZip, swapZip);
    if (runtime) {
      const beforeVols = labResources(runtime, 'volumes');
      const origOpenSync = fs.openSync;
      let swapped = false;
      fs.openSync = function wrappedOpenSync(p, flags, mode) {
        if (!swapped && p === swapZip) {
          swapped = true;
          fs.unlinkSync(swapZip);
          fs.symlinkSync(realZip, swapZip);
        }
        return origOpenSync.call(fs, p, flags, mode);
      };
      try {
        await assert.rejects(
          () => inspectTarget(swapZip, { runtime }),
          /input is not a regular file/,
        );
      } finally {
        fs.openSync = origOpenSync;
      }
      assert.equal(swapped, true);
      assert.equal(labResources(runtime, 'volumes'), beforeVols);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
