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
  finalizeReport,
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

test('tree limit errors preserve findings and omit identity/receipt while non-limit, bad-source, and malformed reports still throw', async () => {
  const validGitSource = {
    source_type: 'git_url',
    git_commit: 'a'.repeat(40),
    git_tree: 'b'.repeat(40),
  };

  // 1. All 4 tree limit error codes preserve findings/counts, record a gap independent of existing gaps,
  //    force coverage_complete=false, and emit null content_identity and receipt.
  for (const code of ['tree_entry_limit', 'tree_dir_limit', 'tree_depth_limit', 'tree_size_limit']) {
    for (const hasHigh of [true, false]) {
      const existingGap = {
        kind: 'opaque_binary',
        file_ref: 'F0001',
        file_sha256: '1'.repeat(12),
        ext: '.bin',
        safe_path: 'blob.bin',
        reason: 'Existing gap.',
      };
      const raw = {
        schema: REPORT_SCHEMA_VERSION,
        policy_version: POLICY_VERSION,
        verdict: hasHigh ? 'HIGH_RISK' : 'INCOMPLETE',
        coverage_complete: true, // intentionally wrong to verify finalizeReport forces false
        content_identity: null,
        receipt: `labv1:sha256:${'f'.repeat(64)}`, // intentionally populated to verify finalizeReport forces null
        tree: null,
        tree_error: code,
        counts: { high: hasHigh ? 1 : 0, medium: 1, info: 0 },
        stats: { entries_walked: 10, files_walked: 10, files_scanned: 9, minified_skipped: 0, binaries_skipped: 1, oversized_skipped: 0, symlinks_seen: 0, limit_hit: code === 'tree_entry_limit' },
        findings_total: hasHigh ? 2 : 1,
        findings_omitted: 0,
        findings_truncated: false,
        findings: hasHigh
          ? [{ severity: 'high', category: 'package_rce', indicator: 'npm_lifecycle_hook', file_ref: 'F0002', file_sha256: '2'.repeat(12), ext: '.json', safe_path: 'package.json', line: 1, detail: 'hook' }]
          : [],
        coverage_gaps_total: 1,
        coverage_gaps_omitted: 0,
        coverage_gaps_truncated: false,
        coverage_gaps: [existingGap],
        disclaimer: 'test',
      };

      const finalized = finalizeReport(raw, validGitSource, 'https://example.test/repo.git', { isolated: true, runtime: 'docker' });
      assert.equal(finalized.verdict, hasHigh ? 'HIGH_RISK' : 'INCOMPLETE');
      assert.equal(finalized.coverage_complete, false);
      assert.equal(finalized.content_identity, null);
      assert.equal(finalized.receipt, null);
      assert.equal(finalized.tree, undefined);
      assert.equal(finalized.tree_error, undefined);
      assert.equal(finalized.counts.high, hasHigh ? 1 : 0);
      assert.equal(finalized.coverage_gaps_total, 2);
      assert.ok(finalized.coverage_gaps.some(g => g.kind === code));
      assert.ok(finalized.coverage_gaps.some(g => g.kind === 'opaque_binary'));

      const json = sanitizeForAgentJson(finalized);
      assert.equal(json.schema, REPORT_SCHEMA_VERSION);
      assert.equal(json.verdict, hasHigh ? 'HIGH_RISK' : 'INCOMPLETE');
      assert.equal(json.coverage_complete, false);
      assert.equal(json.content_identity, null);
      assert.equal(json.receipt, null);
      assert.equal(json.coverage_gaps_total, 2);
      assert.equal(JSON.stringify(json).includes('blob.bin'), false);

      const rendered = formatTerminalReport(finalized);
      assert.match(rendered, /Identity:\s+unavailable \(incomplete snapshot\)/);
      assert.match(rendered, /Receipt:\s+none \(incomplete snapshot\)/);
    }
  }

  // 2. Non-limit tree errors, missing tree without limit code, bad source, and malformed reports MUST still throw.
  const baseMalformedOk = {
    counts: { high: 0, medium: 0, info: 0 },
    stats: { limit_hit: false },
    findings: [],
    coverage_gaps: [],
    coverage_gaps_total: 0,
  };
  for (const badCode of ['tree_symlink_refused', 'tree_special_file_refused', 'tree_ambiguous_path', 'tree_root_invalid', 'tree_read_race', 'tree_io_error', null]) {
    assert.throws(
      () => finalizeReport({ ...baseMalformedOk, tree: null, tree_error: badCode }, validGitSource, 'https://example.test/repo.git', { isolated: true, runtime: 'docker' }),
      /Lab (?:content hashing failed|failed to compute canonical content digest)/,
    );
  }
  assert.throws(
    () => finalizeReport({ ...baseMalformedOk, tree: null, tree_error: 'tree_dir_limit' }, { source_type: 'git_url', git_commit: 'bad', git_tree: 'bad' }, 'https://example.test/repo.git', { isolated: true, runtime: 'docker' }),
    /Invalid Git commit or tree SHA/,
  );
  assert.throws(
    () => finalizeReport({ tree: null, tree_error: 'tree_dir_limit' }, validGitSource, 'https://example.test/repo.git', { isolated: true, runtime: 'docker' }),
    /malformed report/,
  );
  assert.throws(
    () => finalizeReport({ ...baseMalformedOk, tree: { tree_version: TREE_HASH_VERSION }, tree_error: 'tree_dir_limit' }, validGitSource, 'https://example.test/repo.git', { isolated: true, runtime: 'docker' }),
    /malformed report/,
  );

  // 3. End-to-end inspectTarget with staged depth exceeding canonical tree limit (high + benign)
  const dir = tempDir();
  try {
    const deepBenign = path.join(dir, 'deep-benign');
    let cur = deepBenign;
    for (let i = 0; i < 34; i++) cur = path.join(cur, 'd');
    writeFiles(cur, { 'leaf.txt': 'ok\n' });
    writeFiles(deepBenign, { 'README.md': '# Deep\n' });

    // Pre-stage refusal still throws when default staging limits apply
    await assert.rejects(() => inspectTarget(deepBenign, { noContainer: true }), /exceeding maximum depth/);

    // Once staging succeeds, canonical tree depth limit preserves report with null identity/receipt
    const benignRep = await inspectTarget(deepBenign, { noContainer: true, limits: { maxDepth: 40 } });
    assert.equal(benignRep.verdict, 'INCOMPLETE');
    assert.equal(benignRep.coverage_complete, false);
    assert.equal(benignRep.content_identity, null);
    assert.equal(benignRep.receipt, null);
    assert.ok(benignRep.coverage_gaps.some(g => g.kind === 'tree_depth_limit'));
    assert.ok(benignRep.coverage_gaps.some(g => g.kind === 'depth_limit'));

    // Adding a high finding yields HIGH_RISK while preserving the tree_depth_limit gap and null identity/receipt
    writeFiles(deepBenign, { 'package.json': JSON.stringify({ name: 'bad', scripts: { postinstall: 'echo pwn' } }) });
    const highRep = await inspectTarget(deepBenign, { noContainer: true, limits: { maxDepth: 40 } });
    assert.equal(highRep.verdict, 'HIGH_RISK');
    assert.equal(highRep.counts.high, 1);
    assert.equal(highRep.coverage_complete, false);
    assert.equal(highRep.content_identity, null);
    assert.equal(highRep.receipt, null);
    assert.ok(highRep.findings.some(f => f.indicator === 'npm_lifecycle_hook'));
    assert.ok(highRep.coverage_gaps.some(g => g.kind === 'tree_depth_limit'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('live Docker oversized remote Git worktree preserves findings/verdict via CLI and refuses verified shell with cleanup', async t => {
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

    // Start with a clean commit to obtain a valid receipt for stale-receipt shell refusal check
    git(workRepo, ['init', '-b', 'main']);
    writeFiles(workRepo, { 'README.md': '# Clean base\n' });
    git(workRepo, ['add', '.']);
    git(workRepo, ['commit', '-m', 'clean base']);
    git(dir, ['clone', '--bare', workRepo, bareRepo]);
    fs.chmodSync(dir, 0o755);
    spawnSync('chmod', ['-R', 'a+rX', bareRepo]);

    const beforeVols = labResources(runtime, 'volumes');
    const beforeCtrs = labResources(runtime, 'containers');

    server = startContainerGitServer(runtime, bareRepo);
    const cleanRep = await inspectTarget(server.url, { runtime, timeoutMs: 30_000 });
    assert.equal(cleanRep.verdict, 'CLEAN');
    assert.ok(isValidReceipt(cleanRep.receipt));
    server.close();
    server = null;

    // Push a deep tree (>32 levels) WITHOUT high findings -> exit 4 INCOMPLETE, null identity & receipt
    const deepSub = path.join(workRepo, ...Array.from({ length: 34 }, () => 'd'));
    writeFiles(deepSub, { 'leaf.txt': 'deep\n' });
    git(workRepo, ['add', '.']);
    git(workRepo, ['commit', '-m', 'oversized depth benign']);
    git(workRepo, ['push', bareRepo, 'main']);
    spawnSync('chmod', ['-R', 'a+rX', bareRepo]);

    server = startContainerGitServer(runtime, bareRepo);
    const cliBenign = runCli(['inspect', server.url, '--json']);
    assert.equal(cliBenign.status, 4, cliBenign.stderr);
    const jBenign = JSON.parse(cliBenign.stdout);
    assert.equal(jBenign.schema, REPORT_SCHEMA_VERSION);
    assert.equal(jBenign.verdict, 'INCOMPLETE');
    assert.equal(jBenign.coverage_complete, false);
    assert.equal(jBenign.content_identity, null);
    assert.equal(jBenign.receipt, null);
    assert.equal(jBenign.counts.high, 0);
    assert.ok(jBenign.coverage_gaps.some(g => g.kind === 'tree_depth_limit'));
    assert.equal(cliBenign.stdout.includes('leaf.txt'), false);

    // Verified shell with prior valid receipt MUST refuse absent evidence before opening and clean up
    const refusedShell = runCli(
      ['shell', server.url, '--expect', cleanRep.receipt],
      { input: 'echo NO_SHELL_ALLOWED\n' },
    );
    assert.equal(refusedShell.status, 4, refusedShell.stderr);
    assert.equal(refusedShell.stdout.includes('NO_SHELL_ALLOWED'), false);
    assert.equal(refusedShell.stderr.includes('[VERIFIED]'), false);
    assert.match(refusedShell.stderr, /VERIFICATION FAILED/);
    assert.equal(labResources(runtime, 'volumes', refusedShell.pid), '');
    assert.equal(labResources(runtime, 'containers', refusedShell.pid), '');

    const inProcRefusal = await openShell(server.url, { runtime, expect: cleanRep.receipt, timeoutMs: 30_000 });
    assert.equal(inProcRefusal.state, 'refused');
    assert.equal(inProcRefusal.reason, 'receipt_unavailable');
    assert.equal(inProcRefusal.actual_receipt, null);
    assert.equal(inProcRefusal.coverage_complete, false);
    assert.equal(inProcRefusal.volume_removed, true);
    server.close();
    server = null;

    // Add a high finding on top of the oversized depth tree -> exit 2 HIGH_RISK, null identity & receipt
    writeFiles(workRepo, { 'package.json': JSON.stringify({ name: 'bad', scripts: { postinstall: 'echo pwn' } }) });
    git(workRepo, ['add', 'package.json']);
    git(workRepo, ['commit', '-m', 'oversized depth with high']);
    git(workRepo, ['push', bareRepo, 'main']);
    spawnSync('chmod', ['-R', 'a+rX', bareRepo]);

    server = startContainerGitServer(runtime, bareRepo);
    const cliHigh = runCli(['inspect', server.url, '--json']);
    assert.equal(cliHigh.status, 2, cliHigh.stderr);
    const jHigh = JSON.parse(cliHigh.stdout);
    assert.equal(jHigh.schema, REPORT_SCHEMA_VERSION);
    assert.equal(jHigh.verdict, 'HIGH_RISK');
    assert.equal(jHigh.coverage_complete, false);
    assert.equal(jHigh.content_identity, null);
    assert.equal(jHigh.receipt, null);
    assert.equal(jHigh.counts.high, 1);
    assert.ok(jHigh.findings.some(f => f.severity === 'high' && f.indicator === 'npm_lifecycle_hook'));
    assert.ok(jHigh.coverage_gaps.some(g => g.kind === 'tree_depth_limit'));

    const refusedHighShell = await openShell(server.url, { runtime, expect: cleanRep.receipt, timeoutMs: 30_000 });
    assert.equal(refusedHighShell.state, 'refused');
    assert.equal(refusedHighShell.reason, 'receipt_unavailable');
    assert.equal(refusedHighShell.verdict, 'HIGH_RISK');
    assert.equal(refusedHighShell.exit_code, 2);
    assert.equal(refusedHighShell.volume_removed, true);

    server.close();
    server = null;

    assert.equal(labResources(runtime, 'volumes'), beforeVols, 'Zero leaked 00lab-* volumes');
    assert.equal(labResources(runtime, 'containers'), beforeCtrs, 'Zero leaked 00lab-* containers');
  } finally {
    if (server) server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('bundled .git ref/log paths containing hooks do not false-positive while real .git/hooks, worktree, and submodule hooks still flag HIGH_RISK', async () => {
  const dir = tempDir();
  try {
    const refDir = path.join(dir, 'branch-hooks');
    writeFiles(refDir, {
      '.git/refs/heads/hooks/feature': '1'.repeat(40) + '\n',
      '.git/refs/tags/hooks/v1': '2'.repeat(40) + '\n',
      '.git/refs/remotes/origin/hooks/topic': '3'.repeat(40) + '\n',
      '.git/logs/refs/heads/hooks/feature': '0000000000000000000000000000000000000000 ' + '1'.repeat(40) + ' Test <t@e.invalid> 1700000000 +0000\tcommit\n',
      '.git/modules/sub/refs/heads/hooks/feature': '4'.repeat(40) + '\n',
      '.git/hooks/pre-commit.sample': '#!/bin/sh\necho sample\n',
    });
    const cleanCli = runCli(['inspect', refDir, '--no-container', '--json']);
    assert.equal(cleanCli.status, 0, cleanCli.stderr);
    const jClean = JSON.parse(cleanCli.stdout);
    assert.equal(jClean.verdict, 'CLEAN');
    assert.equal(jClean.counts.high, 0);

    // Real .git/hooks/pre-commit flags HIGH_RISK (only once, not for refs)
    writeFiles(refDir, { '.git/hooks/pre-commit': '#!/bin/sh\necho active\n' });
    const realHookCli = runCli(['inspect', refDir, '--no-container', '--json']);
    assert.equal(realHookCli.status, 2, realHookCli.stderr);
    const jReal = JSON.parse(realHookCli.stdout);
    assert.equal(jReal.verdict, 'HIGH_RISK');
    assert.equal(jReal.findings.filter(f => f.indicator === 'git_hook_bundled').length, 1);

    // Submodule and worktree hooks also stay protected
    const subDir = path.join(dir, 'submodule-hook');
    writeFiles(subDir, {
      '.git/modules/sub/hooks/post-checkout': '#!/bin/sh\necho sub\n',
      '.git/worktrees/wt1/hooks/pre-commit': '#!/bin/sh\necho wt\n',
    });
    const subRep = await inspectTarget(subDir, { noContainer: true });
    assert.equal(subRep.verdict, 'HIGH_RISK');
    assert.equal(subRep.findings.filter(f => f.indicator === 'git_hook_bundled').length, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('extract.py single transport root allowance does not weaken untrusted tar limits and aligns 20,000-entry local/Docker parity', async () => {
  const runtime = detectRuntime();
  const dir = tempDir();
  try {
    // 1. Untrusted tar archive with leading '.' + 3 files MUST still fail --max-files 3 (limits not weakened)
    const rootTar = path.join(dir, 'root-plus-3.tar');
    const dupRootTar = path.join(dir, 'two-roots-plus-3.tar');
    const mk = spawnSync('python3', ['-c', `
import tarfile, io
def add_dir(t, name):
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.DIRTYPE
    t.addfile(ti)
def add_file(t, name, body=b'x'):
    ti = tarfile.TarInfo(name)
    ti.size = len(body)
    t.addfile(ti, io.BytesIO(body))
with tarfile.open(${JSON.stringify(rootTar)}, 'w') as t:
    add_dir(t, '.')
    for i in range(3):
        add_file(t, f'./f{i}.txt')
with tarfile.open(${JSON.stringify(dupRootTar)}, 'w') as t:
    add_dir(t, '.')
    add_dir(t, './')
    for i in range(3):
        add_file(t, f'./f{i}.txt')
`], { encoding: 'utf8' });
    assert.equal(mk.status, 0, mk.stderr);

    // Without --allow-single-root-entry: leading '.' counts -> 4 > 3 -> rejected!
    const rUntrusted = spawnSync('python3', [EXTRACT_PY, rootTar, path.join(dir, 'out-untrusted'), '--format', 'tar', '--max-files', '3'], { encoding: 'utf8' });
    assert.notEqual(rUntrusted.status, 0);
    assert.equal(JSON.parse(rUntrusted.stderr.trim()).code, 'archive_entry_limit_exceeded');

    // With --allow-single-root-entry: single leading '.' is ignored -> 3 <= 3 -> passes!
    const rTrusted = spawnSync('python3', [EXTRACT_PY, rootTar, path.join(dir, 'out-trusted'), '--format', 'tar', '--max-files', '3', '--allow-single-root-entry'], { encoding: 'utf8' });
    assert.equal(rTrusted.status, 0, rTrusted.stderr);
    const trustedJson = JSON.parse(rTrusted.stdout.trim());
    assert.equal(trustedJson.entries, 3);
    assert.equal(trustedJson.files, 3);

    // Even with --allow-single-root-entry, a SECOND '.' entry MUST count -> 4 > 3 -> rejected!
    const rDupRoot = spawnSync('python3', [EXTRACT_PY, dupRootTar, path.join(dir, 'out-dup-root'), '--format', 'tar', '--max-files', '3', '--allow-single-root-entry'], { encoding: 'utf8' });
    assert.notEqual(rDupRoot.status, 0);
    assert.equal(JSON.parse(rDupRoot.stderr.trim()).code, 'archive_entry_limit_exceeded');

    // 2. Live 20,000-file boundary parity between local and Docker (and 20,001 refusal)
    const boundaryDir = path.join(dir, 'exact-20k');
    fs.mkdirSync(boundaryDir);
    for (let i = 0; i < 20_000; i++) {
      fs.closeSync(fs.openSync(path.join(boundaryDir, String(i)), 'w'));
    }
    const local20k = await inspectTarget(boundaryDir, { noContainer: true });
    assert.equal(local20k.verdict, 'CLEAN');
    assert.equal(local20k.content_identity.files, 20_000);
    assert.ok(isValidReceipt(local20k.receipt));

    if (runtime) {
      const beforeVols = labResources(runtime, 'volumes');
      const docker20k = await inspectTarget(boundaryDir, { runtime });
      assert.equal(docker20k.verdict, 'CLEAN');
      assert.equal(docker20k.content_identity.files, 20_000);
      assert.equal(docker20k.receipt, local20k.receipt);
      assert.equal(labResources(runtime, 'volumes'), beforeVols);
    }

    fs.closeSync(fs.openSync(path.join(boundaryDir, 'extra'), 'w'));
    await assert.rejects(() => inspectTarget(boundaryDir, { noContainer: true }), /exceeding maximum entry count/);
    if (runtime) {
      await assert.rejects(() => inspectTarget(boundaryDir, { runtime }), /exceeding maximum entry count/);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('bundled .git/**/hooks flags reserved module names, custom git dirs, refs-like modules, no-HEAD git dirs, executables, and refuses Docker verified handoff while keeping legitimate refs/logs CLEAN', async () => {
  const runtime = detectRuntime();
  const dir = tempDir();
  const validOid = 'b'.repeat(40) + '\n';
  const validReflog = '0000000000000000000000000000000000000000 ' + '1'.repeat(40) + ' Test <t@e.invalid> 1700000000 +0000\tcommit\n';
  const inertHookData = 'static data only\n';

  function createPlausibleNoHeadGitDir(baseDir, relGitDir, hookName, content, mode) {
    const absGitDir = path.join(baseDir, '.git', relGitDir);
    fs.mkdirSync(path.join(absGitDir, 'objects'), { recursive: true });
    fs.mkdirSync(path.join(absGitDir, 'refs'), { recursive: true });
    fs.mkdirSync(path.join(absGitDir, 'hooks'), { recursive: true });
    const hookFile = path.join(absGitDir, 'hooks', hookName);
    fs.writeFileSync(hookFile, content);
    fs.chmodSync(hookFile, mode);
  }

  try {
    // 1. Legitimate non-executable branch/tag/remote refs & reflogs (including remote HEAD sibling and .sample files) stay CLEAN
    const cleanRefsDir = path.join(dir, 'legit-refs');
    writeFiles(cleanRefsDir, {
      '.git/refs/heads/hooks/feature': validOid,
      '.git/refs/heads/team/hooks/feature': validOid,
      '.git/refs/tags/hooks/v1': validOid,
      '.git/refs/remotes/origin/HEAD': 'ref: refs/remotes/origin/main\n',
      '.git/refs/remotes/origin/hooks/topic': validOid,
      '.git/logs/refs/heads/hooks/feature': validReflog,
      '.git/logs/refs/remotes/origin/hooks/topic': validReflog,
      '.git/modules/sub/refs/heads/hooks/feature': validOid,
      '.git/modules/sub/logs/refs/heads/hooks/feature': validReflog,
      '.git/worktrees/wt1/logs/refs/heads/hooks/feature': validReflog,
      '.git/hooks/pre-commit.sample': inertHookData,
      '.git/modules/info/hooks/pre-commit.sample': inertHookData,
    });
    const cleanLocal = await inspectTarget(cleanRefsDir, { noContainer: true });
    assert.equal(cleanLocal.verdict, 'CLEAN');
    assert.equal(cleanLocal.counts.high, 0);
    if (runtime) {
      const beforeVols = labResources(runtime, 'volumes');
      const cleanDocker = await inspectTarget(cleanRefsDir, { runtime });
      assert.equal(cleanDocker.verdict, 'CLEAN');
      assert.equal(cleanDocker.isolated, true);
      assert.equal(cleanDocker.receipt, cleanLocal.receipt);
      assert.equal(labResources(runtime, 'volumes'), beforeVols);
    }

    // 2. Reserved module names (info, libs/info, objects, refs, branches, logs, rr-cache) flag HIGH_RISK even when 0o644
    const reservedModulesDir = path.join(dir, 'reserved-modules');
    const reservedSubmodules = [
      'modules/info',
      'modules/libs/info',
      'modules/objects',
      'modules/refs',
      'modules/branches',
      'modules/logs',
      'modules/rr-cache',
    ];
    for (const sub of reservedSubmodules) {
      createPlausibleNoHeadGitDir(reservedModulesDir, sub, 'pre-commit', inertHookData, 0o644);
    }
    const reservedRep = await inspectTarget(reservedModulesDir, { noContainer: true });
    assert.equal(reservedRep.verdict, 'HIGH_RISK');
    assert.equal(
      reservedRep.findings.filter(f => f.indicator === 'git_hook_bundled').length,
      reservedSubmodules.length,
    );

    // 3. Custom Git directories under .git/**/hooks (including ref-like suffixes outside modules/worktrees) flag HIGH_RISK
    const customGitDir = path.join(dir, 'custom-git-dirs');
    createPlausibleNoHeadGitDir(customGitDir, 'unfamiliar', 'pre-commit', inertHookData, 0o644);
    createPlausibleNoHeadGitDir(customGitDir, 'custom/tree', 'pre-commit', inertHookData, 0o755);
    writeFiles(customGitDir, {
      '.git/custom/refs/heads/hooks/feature': validOid,
    });
    const customRep = await inspectTarget(customGitDir, { noContainer: true });
    assert.equal(customRep.verdict, 'HIGH_RISK');
    assert.equal(customRep.findings.filter(f => f.indicator === 'git_hook_bundled').length, 3);

    // 4. Refs-like module paths and no-HEAD structurally plausible Git dirs (objects + refs siblings, NO HEAD) flag HIGH_RISK
    //    even when the hook file is non-executable (0o644) and mimics valid ref/reflog bytes
    const refLikeModulesDir = path.join(dir, 'ref-like-modules');
    createPlausibleNoHeadGitDir(refLikeModulesDir, 'modules/unit/refs/heads', 'pre-commit', validOid, 0o644);
    createPlausibleNoHeadGitDir(refLikeModulesDir, 'modules/refs/heads', 'pre-commit', validOid, 0o644);
    createPlausibleNoHeadGitDir(refLikeModulesDir, 'modules/unit/logs/refs/heads', 'pre-commit', validReflog, 0o644);
    const refLikeRep = await inspectTarget(refLikeModulesDir, { noContainer: true });
    assert.equal(refLikeRep.verdict, 'HIGH_RISK');
    assert.equal(refLikeRep.findings.filter(f => f.indicator === 'git_hook_bundled').length, 3);

    // 5. Never exempt an executable file as a ref or reflog (even with valid OID/reflog bytes and no Git dir siblings)
    const execRefDir = path.join(dir, 'exec-ref');
    writeFiles(execRefDir, {
      '.git/refs/heads/hooks/feature': validOid,
      '.git/logs/refs/heads/hooks/feature': validReflog,
      '.git/modules/sub/refs/heads/hooks/feature': validOid,
    });
    fs.chmodSync(path.join(execRefDir, '.git/refs/heads/hooks/feature'), 0o755);
    fs.chmodSync(path.join(execRefDir, '.git/logs/refs/heads/hooks/feature'), 0o655);
    fs.chmodSync(path.join(execRefDir, '.git/modules/sub/refs/heads/hooks/feature'), 0o645);
    const execRefRep = await inspectTarget(execRefDir, { noContainer: true });
    assert.equal(execRefRep.verdict, 'HIGH_RISK');
    assert.equal(execRefRep.findings.filter(f => f.indicator === 'git_hook_bundled').length, 3);

    // 6. Avoid trusting path names alone: non-ref inert bytes at a ref path still flag HIGH_RISK
    const badContentRefDir = path.join(dir, 'bad-content-ref');
    writeFiles(badContentRefDir, {
      '.git/refs/heads/hooks/pre-commit': inertHookData,
      '.git/logs/refs/heads/hooks/pre-commit': inertHookData,
    });
    const badContentRep = await inspectTarget(badContentRefDir, { noContainer: true });
    assert.equal(badContentRep.verdict, 'HIGH_RISK');
    assert.equal(badContentRep.findings.filter(f => f.indicator === 'git_hook_bundled').length, 2);

    // 7. Symlink sibling markers fail closed without following links
    const symlinkMarkerDir = path.join(dir, 'symlink-marker');
    writeFiles(symlinkMarkerDir, {
      '.git/refs/heads/hooks/feature': validOid,
      'outside.txt': 'inert\n',
    });
    fs.symlinkSync('../../../outside.txt', path.join(symlinkMarkerDir, '.git/refs/heads/objects'));
    const symlinkScan = scanDirectory(symlinkMarkerDir);
    assert.equal(symlinkScan.verdict, 'HIGH_RISK');
    assert.equal(symlinkScan.coverage_complete, false);
    assert.equal(symlinkScan.findings.filter(f => f.indicator === 'git_hook_bundled').length, 1);
    assert.ok(symlinkScan.coverage_gaps.some(g => g.kind === 'symlink_uninspected'));

    // 8. Live Docker inspect and verified handoff refusal on previously misclassified inert fixture (never executes hooks)
    if (runtime) {
      const beforeVols = labResources(runtime, 'volumes');
      const beforeCtrs = labResources(runtime, 'containers');

      const dockerFixture = path.join(dir, 'docker-misclassified');
      createPlausibleNoHeadGitDir(dockerFixture, 'modules/info', 'pre-commit', inertHookData, 0o755);
      createPlausibleNoHeadGitDir(dockerFixture, 'modules/libs/info', 'pre-commit', inertHookData, 0o755);
      createPlausibleNoHeadGitDir(dockerFixture, 'unfamiliar', 'pre-commit', inertHookData, 0o755);
      createPlausibleNoHeadGitDir(dockerFixture, 'modules/unit/refs/heads', 'pre-commit', validOid, 0o644);

      const dockerRep = await inspectTarget(dockerFixture, { runtime });
      assert.equal(dockerRep.isolated, true);
      assert.equal(dockerRep.verdict, 'HIGH_RISK');
      assert.equal(dockerRep.findings.filter(f => f.indicator === 'git_hook_bundled').length, 4);
      assert.ok(isValidReceipt(dockerRep.receipt));

      // Verified handoff MUST refuse with HIGH_RISK (exit 2), never run shell, and clean up ephemeral volume
      const refusedShell = await openShell(dockerFixture, { runtime, expect: dockerRep.receipt });
      assert.equal(refusedShell.state, 'refused');
      assert.equal(refusedShell.verdict, 'HIGH_RISK');
      assert.equal(refusedShell.exit_code, 2);
      assert.equal(refusedShell.volume_removed, true);

      const refusedCli = runCli(
        ['shell', dockerFixture, '--expect', dockerRep.receipt],
        { input: 'echo SHOULD_NEVER_RUN\n' },
      );
      assert.equal(refusedCli.status, 2);
      assert.equal(refusedCli.stdout.includes('SHOULD_NEVER_RUN'), false);
      assert.equal(refusedCli.stderr.includes('[VERIFIED]'), false);
      assert.equal(labResources(runtime, 'volumes', refusedCli.pid), '');
      assert.equal(labResources(runtime, 'containers', refusedCli.pid), '');

      // Archive containing the misclassified inert hook also flags HIGH_RISK in Docker and refuses verified handoff
      const tarFixture = path.join(dir, 'docker-misclassified.tar');
      const mkTar = spawnSync('python3', ['-c', `
import tarfile
with tarfile.open(${JSON.stringify(tarFixture)}, 'w') as t:
    t.add(${JSON.stringify(path.join(dockerFixture, '.git'))}, arcname='.git')
`], { encoding: 'utf8' });
      assert.equal(mkTar.status, 0, mkTar.stderr);

      const tarDockerRep = await inspectTarget(tarFixture, { runtime });
      assert.equal(tarDockerRep.isolated, true);
      assert.equal(tarDockerRep.verdict, 'HIGH_RISK');
      assert.equal(tarDockerRep.findings.filter(f => f.indicator === 'git_hook_bundled').length, 4);
      const tarRefused = await openShell(tarFixture, { runtime, expect: tarDockerRep.receipt });
      assert.equal(tarRefused.state, 'refused');
      assert.equal(tarRefused.verdict, 'HIGH_RISK');
      assert.equal(tarRefused.exit_code, 2);
      assert.equal(tarRefused.volume_removed, true);

      assert.equal(labResources(runtime, 'volumes'), beforeVols, 'Zero leaked 00lab-* volumes');
      assert.equal(labResources(runtime, 'containers'), beforeCtrs, 'Zero leaked 00lab-* containers');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
