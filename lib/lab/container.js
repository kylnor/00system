'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash, randomUUID } = require('node:crypto');
const { spawnSync, spawn } = require('node:child_process');
const { scanDirectory } = require('./scanner');

const LAB_DIR = __dirname;
const EXTRACT_PY = path.join(LAB_DIR, 'extract.py');
const DEFAULT_STAGE_TIMEOUT_MS = 120_000;
const DEFAULT_INSPECT_TIMEOUT_MS = 120_000;
const SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

function computeImageName() {
  const digest = createHash('sha256');
  for (const name of ['Dockerfile', 'scanner.js', 'extract.py']) {
    digest.update(fs.readFileSync(path.join(LAB_DIR, name)));
  }
  return `00system-lab:v1-${digest.digest('hex').slice(0, 12)}`;
}

const IMAGE_NAME = computeImageName();

const FORBIDDEN_TOP_NAMES = new Set([
  '.ssh', '.aws', '.gnupg', '.env', '.envrc', '.netrc', '.docker', '.kube',
  'credentials', 'gcloud', '.git-credentials',
]);

const FORBIDDEN_NESTED_CRED_NAMES = new Set([
  '.ssh', '.aws', '.gnupg', '.env', '.envrc', '.netrc', '.kube', '.docker', 'credentials', 'gcloud',
  '.git-credentials', '.pypirc', 'id_rsa', 'id_ed25519', 'id_ecdsa',
]);

const FORBIDDEN_SYSTEM_ROOTS = new Set(['/etc', '/root', '/var', '/proc', '/sys', '/dev']);
const MAX_STAGE_ENTRIES = 20_000;
const MAX_STAGE_DIRS = 5_000;
const MAX_STAGE_DEPTH = 32;

const EXTRACTOR_DIAGNOSTICS = {
  archive_not_regular_file: 'Lab archive rejected: input is not a regular file.',
  archive_input_too_large: 'Lab archive rejected: input archive exceeds size limit.',
  archive_unsupported_format: 'Lab archive rejected: unsupported archive format.',
  archive_cd_too_large: 'Lab archive rejected: ZIP central directory exceeds size limit.',
  archive_header_too_large: 'Lab archive rejected: tar header or extension metadata exceeds size limit.',
  archive_entry_limit_exceeded: 'Lab archive rejected: archive exceeds maximum entry count.',
  archive_dir_limit_exceeded: 'Lab archive rejected: archive exceeds maximum directory count.',
  archive_depth_limit_exceeded: 'Lab archive rejected: archive exceeds maximum directory depth.',
  archive_size_limit_exceeded: 'Lab archive rejected: unpacked archive exceeds maximum size.',
  archive_path_unsafe: 'Lab archive rejected: unsafe absolute or NUL member path.',
  archive_path_traversal: 'Lab archive rejected: path traversal member refused.',
  archive_symlink_refused: 'Lab archive rejected: symlink or hardlink entry refused.',
  archive_special_file_refused: 'Lab archive rejected: special device or FIFO entry refused.',
  archive_corrupt: 'Lab archive rejected: malformed or unreadable archive.',
};

function sleepSync(ms) {
  Atomics.wait(SLEEP_BUF, 0, 0, ms);
}

function isGitUrl(source) {
  return /^(?:https?:\/\/|git@|ssh:\/\/)/i.test(source);
}

function validateCloneSource(source) {
  if (!isGitUrl(source)) return;
  if (/^git@(?:\[[0-9a-f:]+\]|[\w.-]+):[^?#]+$/i.test(source)) return;
  let url;
  try { url = new URL(source); } catch {
    throw new Error('Invalid Git URL.');
  }
  const webUserinfo = url.protocol !== 'ssh:' && url.username;
  if (webUserinfo || url.password || url.search || url.hash) {
    throw new Error('Use a Git clone URL without credentials, query strings, or fragments.');
  }
}

function isArchiveFile(filePath) {
  return /\.(?:zip|tar|tar\.gz|tgz|tar\.bz2|tar\.xz)$/i.test(filePath);
}

function mapExtractorError(stderrText, fallbackMessage) {
  const lines = String(stderrText || '').trim().split('\n').reverse();
  for (const line of lines) {
    try {
      const parsed = JSON.parse(line);
      if (parsed && typeof parsed.code === 'string' && EXTRACTOR_DIAGNOSTICS[parsed.code]) {
        return EXTRACTOR_DIAGNOSTICS[parsed.code];
      }
    } catch {
      // Ignore non-JSON stderr lines.
    }
  }
  return fallbackMessage;
}

function guardSecretSource(source, limits = {}) {
  const resolved = path.resolve(source);
  const candidates = [resolved];
  try {
    const real = fs.realpathSync(resolved);
    if (real !== resolved) candidates.push(real);
  } catch {
    // Path may not exist yet or cannot be realpath-ed; resolved still checked.
  }

  const home = path.resolve(os.homedir());
  for (const target of candidates) {
    if (target === path.parse(target).root || target === home || FORBIDDEN_SYSTEM_ROOTS.has(target)) {
      throw new Error('Refusing to stage home or system root directory. Point 00system lab at a specific project or archive.');
    }
    const base = path.basename(target);
    if (FORBIDDEN_TOP_NAMES.has(base)) {
      throw new Error('Refusing to stage obvious secret path. Point 00system lab at code, not credentials.');
    }
  }

  let st = null;
  try { st = fs.lstatSync(resolved); } catch { return; }
  if (!st.isDirectory()) return;

  // Walk the ENTIRE tree admitted to staging (no silent subtree skips, failing closed past staging caps).
  const maxEntries = limits.maxEntries ?? MAX_STAGE_ENTRIES;
  const maxDirs = limits.maxDirs ?? MAX_STAGE_DIRS;
  const maxDepth = limits.maxDepth ?? MAX_STAGE_DEPTH;
  let visitedEntries = 0;
  let visitedDirs = 0;

  function scanNested(dir, depth) {
    if (depth > maxDepth) {
      throw new Error(`Refusing to stage directory exceeding maximum depth (${maxDepth}).`);
    }
    let handle;
    try { handle = fs.opendirSync(dir); } catch {
      throw new Error('Refusing to stage directory with unreadable subdirectories.');
    }
    const subdirs = [];
    try {
      while (true) {
        const entry = handle.readSync();
        if (!entry) break;
        if (++visitedEntries > maxEntries) {
          throw new Error(`Refusing to stage directory exceeding maximum entry count (${maxEntries}).`);
        }
        if (FORBIDDEN_NESTED_CRED_NAMES.has(entry.name)) {
          throw new Error('Refusing to stage directory containing nested credential files or directories.');
        }
        const childPath = path.join(dir, entry.name);
        if (entry.isSymbolicLink()) {
          let linkTarget = '';
          try { linkTarget = fs.readlinkSync(childPath); } catch { /* ignore */ }
          const linkParts = linkTarget.replace(/\\/g, '/').split('/').filter(Boolean);
          if (linkParts.some(seg => FORBIDDEN_NESTED_CRED_NAMES.has(seg))) {
            throw new Error('Refusing to stage directory containing symlink to credential path.');
          }
          continue;
        }
        if (entry.isDirectory()) {
          if (++visitedDirs > maxDirs) {
            throw new Error(`Refusing to stage directory exceeding maximum directory count (${maxDirs}).`);
          }
          subdirs.push(childPath);
        }
      }
    } finally {
      try { handle.closeSync(); } catch { /* ignore */ }
    }
    for (const sub of subdirs) {
      scanNested(sub, depth + 1);
    }
  }

  scanNested(resolved, 1);
}

function detectRuntime() {
  for (const bin of ['docker', 'podman']) {
    const res = spawnSync(bin, ['info'], { stdio: 'ignore', timeout: 5000 });
    if (res.status === 0) return bin;
  }
  return null;
}

function imageExists(runtime) {
  const res = spawnSync(runtime, ['image', 'inspect', IMAGE_NAME], { stdio: 'ignore', timeout: 5000 });
  return res.status === 0;
}

function ensureImage(runtime) {
  if (imageExists(runtime)) return false;
  const res = spawnSync(runtime, ['build', '-t', IMAGE_NAME, LAB_DIR], {
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 180_000,
    encoding: 'utf8',
  });
  if (res.status !== 0) {
    throw new Error(`Failed to build lab container image (${IMAGE_NAME}). Check Docker/Podman daemon health.`);
  }
  return true;
}

function isVolumeMissingResult(res, volumeName) {
  if (!res || res.error || res.signal) return false;
  if (res.status === 0) return false;
  if (!volumeName || typeof volumeName !== 'string') return false;
  const stderr = String(res.stderr || '');
  if (/permission denied|cannot connect|dial unix|connection refused|timed out/i.test(stderr)) {
    return false;
  }
  // Exact anchored Docker & Podman missing-volume diagnostics with strict case-sensitive volumeName equality.
  const lineParsers = [
    /^Error response from daemon:\s*get ([^\s:]+):\s*no such volume$/,
    /^Error:\s*No such volume:\s*([^\s]+)$/,
    /^Error:\s*(?:inspecting object:\s*)?no such volume:?\s+['"]?([^\s'"]+)['"]?$/i,
    /^Error:\s*volume ['"]?([^\s'"]+)['"]? (?:not found|does not exist)$/i,
  ];
  for (const rawLine of stderr.split(/\r?\n/)) {
    const line = rawLine.trim();
    for (const re of lineParsers) {
      const m = re.exec(line);
      if (m && m[1] === volumeName) return true;
    }
  }
  return false;
}

function createLabTracker(runtime, volumeName) {
  const activeContainers = new Set();
  const activeChildren = new Set();
  const interrupted = new Set();
  let volumeCreated = false;

  function forceRemoveContainer(name) {
    if (!name) return;
    // A killed runtime client may have submitted a create request which is
    // still in flight. Retain the exact name until the final volume check.
    interrupted.add(name);
    try {
      spawnSync(runtime, ['rm', '-f', name], { stdio: 'ignore', timeout: 15_000 });
    } catch {
      // Best effort; verified during volume cleanup.
    }
    activeContainers.delete(name);
  }

  function forceRemoveVolumeHolders() {
    try {
      const holders = spawnSync(runtime, ['ps', '-aq', '--filter', `volume=${volumeName}`], {
        encoding: 'utf8',
        timeout: 10_000,
      });
      if (holders.status === 0 && holders.stdout) {
        const ids = holders.stdout.trim().split(/\s+/).filter(Boolean);
        if (ids.length) {
          spawnSync(runtime, ['rm', '-f', ...ids], { stdio: 'ignore', timeout: 15_000 });
        }
      }
    } catch {
      // Best effort.
    }
  }

  function verifyVolumeGone() {
    const res = spawnSync(runtime, ['volume', 'inspect', volumeName], {
      encoding: 'utf8',
      timeout: 10_000,
    });
    return isVolumeMissingResult(res, volumeName);
  }

  function cleanup() {
    for (const child of [...activeChildren]) {
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      activeChildren.delete(child);
    }
    for (const name of [...activeContainers]) {
      forceRemoveContainer(name);
    }
    if (!volumeCreated) return { volume_removed: true };

    const attempts = interrupted.size ? 4 : 2;
    let wasGone = false;
    for (let attempt = 0; attempt < attempts; attempt++) {
      if (attempt > 0) {
        sleepSync(250);
        for (const name of interrupted) forceRemoveContainer(name);
      }
      forceRemoveVolumeHolders();
      try {
        spawnSync(runtime, ['volume', 'rm', '-f', volumeName], { stdio: 'ignore', timeout: 15_000 });
      } catch {
        // Check actual removal state below.
      }
      // Docker can recreate a named volume on a late mount. Require a
      // second, delayed check after an interrupted staging or inspection.
      const gone = verifyVolumeGone();
      if (gone && (!interrupted.size || wasGone)) {
        volumeCreated = false;
        return { volume_removed: true };
      }
      wasGone = gone;
    }
    return { volume_removed: false };
  }

  return {
    markVolumeCreated() { volumeCreated = true; },
    trackContainer(name) { activeContainers.add(name); },
    untrackContainer(name) { activeContainers.delete(name); },
    trackChild(child) { activeChildren.add(child); },
    untrackChild(child) { activeChildren.delete(child); },
    forceRemoveContainer,
    cleanup,
  };
}

function runContainerAsync(runtime, containerName, runArgs, tracker, options = {}) {
  const timeoutMs = options.timeoutMs ?? DEFAULT_INSPECT_TIMEOUT_MS;
  const label = options.label ?? 'Lab container';
  const inheritStdio = options.stdio === 'inherit';

  const fullArgs = ['run', '--name', containerName, ...runArgs];
  tracker.trackContainer(containerName);

  return new Promise((resolve, reject) => {
    const child = spawn(runtime, fullArgs, {
      stdio: inheritStdio ? 'inherit' : ['ignore', 'pipe', 'pipe'],
    });
    tracker.trackChild(child);

    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;

    const timer = timeoutMs > 0
      ? setTimeout(() => {
        timedOut = true;
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
        tracker.forceRemoveContainer(containerName);
      }, timeoutMs)
      : null;

    if (!inheritStdio) {
      child.stdout.on('data', chunk => {
        if (stdout.length < 16 * 1024 * 1024) stdout += chunk.toString('utf8');
      });
      child.stderr.on('data', chunk => {
        if (stderr.length < 64 * 1024) stderr += chunk.toString('utf8');
      });
    }

    const done = (err, result) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      tracker.untrackChild(child);
      if (timedOut || err || (result && result.status !== 0)) {
        tracker.forceRemoveContainer(containerName);
      } else {
        tracker.untrackContainer(containerName);
      }
      if (err) reject(err);
      else resolve(result);
    };

    child.on('error', () => {
      done(new Error(`${label} failed to start.`));
    });

    child.on('close', (code, signal) => {
      if (timedOut) {
        done(new Error(`${label} timed out.`));
        return;
      }
      const exitCode = code ?? (signal ? 128 : 1);
      done(null, { status: exitCode, stdout, stderr });
    });
  });
}

function streamTarIntoStageContainer(runtime, volumeName, localDir, tracker, timeoutMs = DEFAULT_STAGE_TIMEOUT_MS) {
  const containerName = `00lab-${process.pid}-stage-${randomUUID().slice(0, 12)}`;
  tracker.trackContainer(containerName);

  return new Promise((resolve, reject) => {
    const stageArgs = [
      'run', '--rm', '-i',
      '--name', containerName,
      '--network', 'none',
      '--memory', '2g', '--memory-swap', '2g', '--pids-limit', '256',
      '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
      '-v', `${volumeName}:/work`,
      IMAGE_NAME,
      'bash', '-c',
      'set -euo pipefail; mkdir -p /work/repo; python3 /opt/00system-lab/extract.py - /work/repo --format tar && chmod -R a+rX /work',
    ];
    const tarProc = spawn('tar', ['-cf', '-', '-C', localDir, '.'], { stdio: ['ignore', 'pipe', 'pipe'] });
    const stageProc = spawn(runtime, stageArgs, { stdio: ['pipe', 'pipe', 'pipe'] });
    tracker.trackChild(tarProc);
    tracker.trackChild(stageProc);

    let stageErr = '';
    let stageOut = '';
    let timedOut = false;
    let settled = false;
    let tarCode = null;
    let stageCode = null;

    const timer = setTimeout(() => {
      timedOut = true;
      try { tarProc.kill('SIGKILL'); } catch { /* ignore */ }
      try { stageProc.kill('SIGKILL'); } catch { /* ignore */ }
      tracker.forceRemoveContainer(containerName);
    }, timeoutMs);

    tarProc.stderr.on('data', () => { /* intentionally ignored to prevent leaking attacker filenames */ });
    stageProc.stderr.on('data', d => {
      if (stageErr.length < 64 * 1024) stageErr += d.toString('utf8');
    });
    stageProc.stdout.on('data', d => {
      if (stageOut.length < 64 * 1024) stageOut += d.toString('utf8');
    });
    stageProc.stdin.on('error', () => { /* ignore EPIPE if extractor rejects early */ });

    tarProc.stdout.pipe(stageProc.stdin);

    const finalize = (forcedErr) => {
      if (settled) return;
      if (!forcedErr && (tarCode === null || stageCode === null)) return;
      settled = true;
      clearTimeout(timer);
      tracker.untrackChild(tarProc);
      tracker.untrackChild(stageProc);
      if (forcedErr || timedOut || stageCode !== 0 || tarCode !== 0) {
        tracker.forceRemoveContainer(containerName);
      } else {
        tracker.untrackContainer(containerName);
      }
      if (forcedErr) return reject(forcedErr);
      if (timedOut) return reject(new Error('Lab directory staging timed out.'));
      if (stageCode !== 0) {
        return reject(new Error(mapExtractorError(stageErr, 'Lab directory staging failed inside container.')));
      }
      if (tarCode !== 0) return reject(new Error('Lab host tar staging stream failed.'));
      return resolve(stageOut.trim());
    };

    tarProc.on('error', () => {
      try { stageProc.kill('SIGKILL'); } catch { /* ignore */ }
      finalize(new Error('Lab host tar command failed to start.'));
    });
    stageProc.on('error', () => {
      try { tarProc.kill('SIGKILL'); } catch { /* ignore */ }
      finalize(new Error('Lab staging container failed to start.'));
    });

    tarProc.on('close', code => {
      tarCode = code ?? 1;
      finalize();
    });
    stageProc.on('close', code => {
      stageCode = code ?? 1;
      if (stageCode !== 0 && tarCode === null) {
        try { tarProc.kill('SIGKILL'); } catch { /* ignore */ }
      }
      finalize();
    });
  });
}

function streamArchiveIntoStageContainer(runtime, volumeName, archivePath, tracker, timeoutMs = DEFAULT_STAGE_TIMEOUT_MS) {
  const containerName = `00lab-${process.pid}-stage-${randomUUID().slice(0, 12)}`;
  tracker.trackContainer(containerName);

  return new Promise((resolve, reject) => {
    const stageArgs = [
      'run', '--rm', '-i',
      '--name', containerName,
      '--network', 'none',
      '--memory', '2g', '--memory-swap', '2g', '--pids-limit', '256',
      '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
      '-v', `${volumeName}:/work`,
      IMAGE_NAME,
      'bash', '-c',
      'set -euo pipefail; mkdir -p /work/repo; python3 /opt/00system-lab/extract.py - /work/repo && chmod -R a+rX /work',
    ];
    const stageProc = spawn(runtime, stageArgs, { stdio: ['pipe', 'pipe', 'pipe'] });
    tracker.trackChild(stageProc);
    const fileStream = fs.createReadStream(archivePath);

    let stageErr = '';
    let stageOut = '';
    let timedOut = false;
    let settled = false;

    const timer = setTimeout(() => {
      timedOut = true;
      fileStream.destroy();
      try { stageProc.kill('SIGKILL'); } catch { /* ignore */ }
      tracker.forceRemoveContainer(containerName);
    }, timeoutMs);

    stageProc.stderr.on('data', d => {
      if (stageErr.length < 64 * 1024) stageErr += d.toString('utf8');
    });
    stageProc.stdout.on('data', d => {
      if (stageOut.length < 64 * 1024) stageOut += d.toString('utf8');
    });
    stageProc.stdin.on('error', () => { /* ignore EPIPE if extractor rejects early */ });

    const finalize = (err, out) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fileStream.destroy();
      tracker.untrackChild(stageProc);
      if (err || timedOut) tracker.forceRemoveContainer(containerName);
      else tracker.untrackContainer(containerName);
      if (err) reject(err);
      else resolve(out);
    };

    fileStream.on('error', () => {
      try { stageProc.kill('SIGKILL'); } catch { /* ignore */ }
      finalize(new Error('Failed to read local archive file.'));
    });
    stageProc.on('error', () => {
      finalize(new Error('Lab staging container failed to start.'));
    });

    fileStream.pipe(stageProc.stdin);
    stageProc.on('close', code => {
      if (timedOut) {
        finalize(new Error('Lab archive staging timed out.'));
        return;
      }
      if (code !== 0) {
        finalize(new Error(mapExtractorError(stageErr, 'Lab archive staging failed (invalid or disallowed archive).')));
        return;
      }
      finalize(null, stageOut.trim());
    });
  });
}

async function stageIntoVolume(runtime, volumeName, source, tracker, timeoutMs = DEFAULT_STAGE_TIMEOUT_MS) {
  if (isGitUrl(source)) {
    const containerName = `00lab-${process.pid}-clone-${randomUUID().slice(0, 12)}`;
    const res = await runContainerAsync(runtime, containerName, [
      '--rm',
      '--network', 'bridge',
      '--memory', '2g', '--memory-swap', '2g', '--pids-limit', '256',
      '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
      '-e', `LAB_SRC=${source}`,
      '-v', `${volumeName}:/work`,
      IMAGE_NAME,
      'bash', '-c',
      'set -euo pipefail; git -c protocol.ext.allow=never -c protocol.file.allow=never -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.symlinks=false -c filter.lfs.smudge= -c filter.lfs.process= clone --depth 1 --no-local --no-recurse-submodules -- "$LAB_SRC" /work/repo && chmod -R a+rX /work',
    ], tracker, { timeoutMs, label: 'Lab git clone' });
    if (res.status !== 0) {
      throw new Error('Lab git clone failed (network error, invalid repository, or disallowed git protocol).');
    }
    return { source_type: 'git_url' };
  }

  const resolved = path.resolve(source);
  if (!fs.existsSync(resolved)) throw new Error('Target path does not exist.');
  guardSecretSource(resolved);
  const stat = fs.lstatSync(resolved);
  if (stat.isDirectory()) {
    await streamTarIntoStageContainer(runtime, volumeName, resolved, tracker, timeoutMs);
    return { source_type: 'directory' };
  }
  if (stat.isFile() && isArchiveFile(resolved)) {
    await streamArchiveIntoStageContainer(runtime, volumeName, resolved, tracker, timeoutMs);
    return { source_type: 'archive' };
  }
  throw new Error('Unsupported local target. Supply a git URL, directory, or .zip/.tar archive.');
}

async function inspectInContainer(source, runtime, options = {}) {
  ensureImage(runtime);
  const volumeName = `00lab-${process.pid}-${randomUUID().slice(0, 12)}`;
  const tracker = createLabTracker(runtime, volumeName);
  const timeoutMs = options.timeoutMs ?? DEFAULT_INSPECT_TIMEOUT_MS;

  const onSigint = () => { tracker.cleanup(); process.exit(130); };
  const onSigterm = () => { tracker.cleanup(); process.exit(143); };
  process.once('SIGINT', onSigint);
  process.once('SIGTERM', onSigterm);

  let primaryError = null;
  try {
    const volRes = spawnSync(runtime, ['volume', 'create', volumeName], {
      encoding: 'utf8',
      timeout: 30_000,
    });
    if (volRes.status !== 0) throw new Error('Lab failed to create ephemeral container volume.');
    tracker.markVolumeCreated();

    const staged = await stageIntoVolume(runtime, volumeName, source, tracker, timeoutMs);

    // Stage 2 (inspect): offline, read-only rootfs + volume :ro + noexec tmpfs + non-root user.
    const scanName = `00lab-${process.pid}-scan-${randomUUID().slice(0, 12)}`;
    const inspectArgs = [
      '--rm',
      '--network', 'none',
      '--read-only',
      '--tmpfs', '/tmp:rw,noexec,nosuid,size=64m',
      '--memory', '2g', '--memory-swap', '2g', '--pids-limit', '256',
      '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
    ];
    if (runtime === 'podman') inspectArgs.push('--userns=keep-id');
    else inspectArgs.push('--user', '65534:65534');
    inspectArgs.push(
      '-v', `${volumeName}:/work:ro`,
      IMAGE_NAME,
      'node', '/opt/00system-lab/scanner.js', '/work/repo',
    );

    const scanRes = await runContainerAsync(runtime, scanName, inspectArgs, tracker, {
      timeoutMs,
      label: 'Lab container inspection',
    });
    if (scanRes.status !== 0) {
      throw new Error('Lab container inspection failed.');
    }
    let report;
    try {
      report = JSON.parse(scanRes.stdout.trim());
    } catch {
      throw new Error('Lab scanner returned malformed JSON output.');
    }
    return {
      ...report,
      target: source,
      source_type: staged.source_type,
      isolated: true,
      runtime,
    };
  } catch (err) {
    primaryError = err;
    throw err;
  } finally {
    process.removeListener('SIGINT', onSigint);
    process.removeListener('SIGTERM', onSigterm);
    const cleanupRes = tracker.cleanup();
    if (!cleanupRes.volume_removed && !primaryError) {
      throw new Error(`Lab failed to verify removal of ephemeral volume ${volumeName}.`);
    }
  }
}

async function inspectLocally(source, options = {}) {
  if (isGitUrl(source)) {
    throw new Error('Inspecting remote Git URLs requires Docker or Podman. Clone manually or install Docker/Podman.');
  }
  const resolved = path.resolve(source);
  if (!fs.existsSync(resolved)) throw new Error('Target path does not exist.');
  guardSecretSource(resolved);
  const stat = fs.lstatSync(resolved);

  if (stat.isDirectory()) {
    const report = scanDirectory(resolved);
    return {
      ...report,
      target: source,
      source_type: 'directory',
      isolated: false,
      runtime: 'local-static',
    };
  }

  if (stat.isFile() && isArchiveFile(resolved)) {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), '00lab-static-'));
    const extractDir = path.join(tmpRoot, 'repo');
    const timeoutMs = options.timeoutMs ?? 60_000;
    let activeChild = null;
    const cleanupTmp = () => {
      if (activeChild && activeChild.pid) {
        const pid = activeChild.pid;
        try { process.kill(pid, 'SIGKILL'); } catch { /* already exited */ }
        // Briefly confirm child is dead/zombie before removing tmpRoot so no late write races rmSync.
        for (let i = 0; i < 20; i++) {
          try {
            process.kill(pid, 0);
            if (fs.existsSync(`/proc/${pid}/stat`)) {
              const statLine = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
              const afterComm = statLine.slice(statLine.lastIndexOf(')') + 2);
              if (afterComm.startsWith('Z')) break;
            }
            sleepSync(10);
          } catch {
            break;
          }
        }
      }
      try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch { /* ignore */ }
    };
    const onSigint = () => { cleanupTmp(); process.exit(130); };
    const onSigterm = () => { cleanupTmp(); process.exit(143); };
    process.once('SIGINT', onSigint);
    process.once('SIGTERM', onSigterm);

    try {
      fs.chmodSync(tmpRoot, 0o700);
      fs.mkdirSync(extractDir, { mode: 0o700 });
      const res = await new Promise((resolve, reject) => {
        const child = spawn('python3', [EXTRACT_PY, resolved, extractDir, '--temp-dir', tmpRoot], {
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        activeChild = child;
        let stderr = '';
        let timedOut = false;
        let settled = false;
        const timer = setTimeout(() => {
          timedOut = true;
          try { child.kill('SIGKILL'); } catch { /* ignore */ }
        }, timeoutMs);
        child.stderr.on('data', chunk => {
          if (stderr.length < 64 * 1024) stderr += chunk.toString('utf8');
        });
        const finish = (err, out) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          activeChild = null;
          if (err) reject(err);
          else resolve(out);
        };
        child.on('error', () => finish(new Error('Local archive extractor failed to start.')));
        child.on('close', (code, signal) => {
          if (timedOut) return finish(new Error('Local archive extraction timed out.'));
          finish(null, { status: code ?? (signal ? 128 : 1), stderr });
        });
      });
      if (res.status !== 0) {
        throw new Error(mapExtractorError(res.stderr, 'Local archive extraction failed (invalid or disallowed archive).'));
      }
      const report = scanDirectory(extractDir);
      return {
        ...report,
        target: source,
        source_type: 'archive',
        isolated: false,
        runtime: 'local-static',
      };
    } finally {
      process.removeListener('SIGINT', onSigint);
      process.removeListener('SIGTERM', onSigterm);
      cleanupTmp();
    }
  }

  throw new Error('Unsupported local target. Supply a directory or .zip/.tar archive.');
}

async function inspectTarget(source, options = {}) {
  validateCloneSource(source);
  const noContainer = Boolean(options.noContainer);
  const runtime = noContainer ? null : (options.runtime ?? detectRuntime());
  if (runtime) return inspectInContainer(source, runtime, options);
  return inspectLocally(source, options);
}

async function openShell(source, options = {}) {
  validateCloneSource(source);
  const runtime = options.runtime ?? detectRuntime();
  if (!runtime) throw new Error('`00system lab shell` requires Docker or Podman.');
  ensureImage(runtime);

  const volumeName = `00lab-${process.pid}-${randomUUID().slice(0, 12)}`;
  const tracker = createLabTracker(runtime, volumeName);

  const onSigint = () => { tracker.cleanup(); process.exit(130); };
  const onSigterm = () => { tracker.cleanup(); process.exit(143); };
  process.once('SIGINT', onSigint);
  process.once('SIGTERM', onSigterm);

  let exitCode = 0;
  let cleanupRes = { volume_removed: false };
  try {
    const volRes = spawnSync(runtime, ['volume', 'create', volumeName], {
      encoding: 'utf8',
      timeout: 30_000,
    });
    if (volRes.status !== 0) throw new Error('Lab failed to create ephemeral container volume.');
    tracker.markVolumeCreated();

    await stageIntoVolume(runtime, volumeName, source, tracker, options.timeoutMs ?? DEFAULT_STAGE_TIMEOUT_MS);
    const network = options.net ? 'bridge' : 'none';
    process.stderr.write(
      options.net
        ? '00system lab shell: NETWORK ON (zero host mounts, watch outbound traffic; exit destroys box).\n'
        : '00system lab shell: OFFLINE sandbox (no network, no host mounts; exit destroys box).\n',
    );
    const shellName = `00lab-${process.pid}-shell-${randomUUID().slice(0, 12)}`;
    const shellArgs = [
      '--rm', '-it',
      '--network', network,
      '--memory', '4g', '--memory-swap', '4g', '--pids-limit', '512',
      '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
    ];
    if (runtime === 'podman') shellArgs.push('--userns=keep-id');
    shellArgs.push('-v', `${volumeName}:/work:rw`, '-w', '/work/repo', IMAGE_NAME, 'bash');

    const res = await runContainerAsync(runtime, shellName, shellArgs, tracker, {
      timeoutMs: 0,
      label: 'Lab shell',
      stdio: 'inherit',
    });
    exitCode = res.status;
  } finally {
    process.removeListener('SIGINT', onSigint);
    process.removeListener('SIGTERM', onSigterm);
    cleanupRes = tracker.cleanup();
  }
  return { state: 'exited', exit_code: exitCode, volume_removed: cleanupRes.volume_removed };
}

function checkLab() {
  const runtime = detectRuntime();
  const hasPython = spawnSync('python3', ['--version'], { stdio: 'ignore' }).status === 0;
  return {
    state: runtime ? 'ready' : 'static_only',
    runtime: runtime ?? 'none',
    image: runtime ? (imageExists(runtime) ? IMAGE_NAME : 'not_built_yet') : null,
    python3_extractor: hasPython,
    note: runtime
      ? `Container isolation available via ${runtime}.`
      : 'Docker/Podman not detected; local read-only static inspection still works.',
  };
}

module.exports = {
  IMAGE_NAME,
  detectRuntime,
  guardSecretSource,
  isVolumeMissingResult,
  inspectTarget,
  openShell,
  checkLab,
};
