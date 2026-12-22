'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const REPO_ROOT = path.resolve(__dirname, '..');
const SKILL_DIR = path.join(REPO_ROOT, 'skills', 'zero-fleet-management');
const SKILL_MD = path.join(SKILL_DIR, 'SKILL.md');
const FLEET_PICK = path.join(SKILL_DIR, 'scripts', 'fleet-pick.py');
const FLEET_MAINT = path.join(SKILL_DIR, 'scripts', 'fleet-maint.py');
const EXAMPLE_CONFIG = path.join(SKILL_DIR, 'references', 'fleet.example.json');

function tempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

// The first Python start on a fresh Windows machine can take more than 15 seconds.
const PYTHON_TIMEOUT = 60_000;

function runFleetPick(args) {
  return spawnSync('python3', [FLEET_PICK, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: PYTHON_TIMEOUT,
  });
}

function runFleetMaint(args, opts = {}) {
  return spawnSync('python3', [FLEET_MAINT, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: PYTHON_TIMEOUT,
    ...opts,
  });
}

test('zero-fleet-management skill has valid frontmatter, self-contained files, and no symlinks', () => {
  const raw = fs.readFileSync(SKILL_MD, 'utf8');
  assert.match(raw, /^---\nname:\s*zero-fleet-management\ndescription:\s*.+\n---/);

  // Verify every relative markdown link inside SKILL.md resolves to a regular file within SKILL_DIR.
  const linkMatches = [...raw.matchAll(/\[[^\]]+\]\(([^)]+)\)/g)];
  assert.ok(linkMatches.length >= 3, 'SKILL.md should link to its reference files');
  for (const [, rel] of linkMatches) {
    if (/^https?:\/\//.test(rel) || rel.startsWith('#')) continue;
    const resolved = path.resolve(SKILL_DIR, rel);
    assert.ok(resolved.startsWith(SKILL_DIR + path.sep), `Link escapes skill directory: ${rel}`);
    const stat = fs.lstatSync(resolved);
    assert.ok(stat.isFile() && !stat.isSymbolicLink(), `Referenced file must be a regular file: ${rel}`);
  }

  // Verify no symlinks anywhere under SKILL_DIR and fleet-pick.py is executable.
  const stack = [SKILL_DIR];
  while (stack.length) {
    const dir = stack.pop();
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      const stat = fs.lstatSync(full);
      assert.equal(stat.isSymbolicLink(), false, `Symlinks are not allowed in canonical skills: ${full}`);
      if (stat.isDirectory()) stack.push(full);
    }
  }

  if (process.platform === 'win32') return; // Windows has no executable bit.
  const mode = fs.statSync(FLEET_PICK).mode;
  assert.ok((mode & 0o111) !== 0, 'scripts/fleet-pick.py must be executable');
  const maintMode = fs.statSync(FLEET_MAINT).mode;
  assert.ok((maintMode & 0o111) !== 0, 'scripts/fleet-maint.py must be executable');
});

test('fleet.example.json is valid and ships in npm pack allowlist', () => {
  const cfg = JSON.parse(fs.readFileSync(EXAMPLE_CONFIG, 'utf8'));
  assert.equal(typeof cfg.hub_penalty, 'number');
  assert.ok(Array.isArray(cfg.ci_processes) && cfg.ci_processes.length >= 1);
  assert.ok(Array.isArray(cfg.hosts) && cfg.hosts.length === 3);
  assert.deepEqual(cfg.hosts.map(h => h.name).sort(), ['builder-1', 'hub', 'mac-workstation']);

  const packed = spawnSync('npm', ['pack', '--dry-run', '--json'], {
    shell: process.platform === 'win32', // npm is a .cmd file there
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: 60_000,
  });
  assert.equal(packed.status, 0, packed.stderr);
  const info = JSON.parse(packed.stdout);
  const pkgInfo = Array.isArray(info) ? info[0] : Object.values(info)[0];
  const paths = new Set(pkgInfo.files.map(f => f.path));
  assert.ok(paths.has('skills/zero-fleet-management/SKILL.md'));
  assert.ok(paths.has('skills/zero-fleet-management/scripts/fleet-pick.py'));
  assert.ok(paths.has('skills/zero-fleet-management/scripts/fleet-maint.py'));
  assert.ok(paths.has('skills/zero-fleet-management/references/fleet.example.json'));
  assert.ok(paths.has('skills/zero-fleet-management/references/systemd-templates.md'));
  assert.ok(paths.has('skills/zero-fleet-management/references/nightly-maintenance.md'));
});

test('fleet-pick.py routes around hub penalty, CI jobs, load/RAM limits, OS filters, and unreachable nodes', () => {
  const tmp = tempDir('00system-fleet-pick-');
  try {
    const fixture1 = path.join(tmp, 'fixture1.json');
    fs.writeFileSync(fixture1, JSON.stringify({
      hub: { reachable: true, load1: 1.2, avail_gb: 24.0, ci_busy: 0 },
      'builder-1': { reachable: true, load1: 1.2, avail_gb: 24.0, ci_busy: 0 },
      'mac-workstation': { reachable: true, load1: 2.4, avail_gb: 16.0, ci_busy: 0 },
    }));

    // 1. Equal load on hub vs builder-1 -> prefers builder-1 due to hub_penalty.
    const r1 = runFleetPick(['--config', EXAMPLE_CONFIG, '--probe-fixture', fixture1, '--json']);
    assert.equal(r1.status, 0, r1.stderr);
    const j1 = JSON.parse(r1.stdout);
    assert.equal(j1.eligible, true);
    assert.equal(j1.recommended, 'builder-1');

    // 2. --best-only prints only the host name.
    const rBest = runFleetPick(['--config', EXAMPLE_CONFIG, '--probe-fixture', fixture1, '--best-only']);
    assert.equal(rBest.status, 0, rBest.stderr);
    assert.equal(rBest.stdout.trim(), 'builder-1');

    // 3. --macos filter selects mac-workstation.
    const rMac = runFleetPick(['--config', EXAMPLE_CONFIG, '--probe-fixture', fixture1, '--macos', '--best-only']);
    assert.equal(rMac.status, 0, rMac.stderr);
    assert.equal(rMac.stdout.trim(), 'mac-workstation');

    // 4. CI active on builder-1 + sleeping mac-workstation -> falls back to hub.
    const fixture2 = path.join(tmp, 'fixture2.json');
    fs.writeFileSync(fixture2, JSON.stringify({
      hub: { reachable: true, load1: 2.0, avail_gb: 20.0, ci_busy: 0 },
      'builder-1': { reachable: true, load1: 1.0, avail_gb: 30.0, ci_busy: 2 },
      'mac-workstation': { reachable: false, reason: 'unreachable' },
    }));
    const r2 = runFleetPick(['--config', EXAMPLE_CONFIG, '--probe-fixture', fixture2, '--json']);
    assert.equal(r2.status, 0, r2.stderr);
    const j2 = JSON.parse(r2.stdout);
    assert.equal(j2.recommended, 'hub');
    const builder = j2.hosts.find(h => h.name === 'builder-1');
    assert.equal(builder.eligible, false);
    assert.match(builder.note, /CI active \(2 jobs\)/);

    // 5. All hosts ineligible (high load, low RAM, unreachable) -> exits 2 with eligible: false.
    const fixture3 = path.join(tmp, 'fixture3.json');
    fs.writeFileSync(fixture3, JSON.stringify({
      hub: { reachable: true, load1: 11.5, avail_gb: 20.0, ci_busy: 0 },
      'builder-1': { reachable: true, load1: 1.0, avail_gb: 4.0, ci_busy: 0 },
      'mac-workstation': { reachable: false, reason: 'unreachable' },
    }));
    const r3 = runFleetPick(['--config', EXAMPLE_CONFIG, '--probe-fixture', fixture3, '--json']);
    assert.equal(r3.status, 2);
    const j3 = JSON.parse(r3.stdout);
    assert.equal(j3.eligible, false);
    assert.equal(j3.recommended, null);

    // 6. Missing config exits 1 with helpful message.
    const rMissing = runFleetPick(['--config', path.join(tmp, 'does-not-exist.json')]);
    assert.equal(rMissing.status, 1);
    assert.match(rMissing.stderr, /Fleet config not found/);

    // 7. Rejects unsafe process names in ci_processes and fractional cores < 1.
    const badCfg = path.join(tmp, 'bad.json');
    fs.writeFileSync(badCfg, JSON.stringify({
      ci_processes: ['Runner.Worker; rm -rf /'],
      hosts: [{ name: 'hub', os: 'linux', ssh: null, cores: 4 }],
    }));
    const rBad = runFleetPick(['--config', badCfg]);
    assert.equal(rBad.status, 1);
    assert.match(rBad.stderr, /Invalid 'ci_processes'/);

    const badCoresCfg = path.join(tmp, 'bad-cores.json');
    fs.writeFileSync(badCoresCfg, JSON.stringify({
      hosts: [{ name: 'hub', os: 'linux', ssh: null, cores: 0.5 }],
    }));
    const rBadCores = runFleetPick(['--config', badCoresCfg]);
    assert.equal(rBadCores.status, 1);
    assert.match(rBadCores.stderr, /cores/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('fleet-maint.py defaults to read-only, gates apt to Debian/Ubuntu, classifies GPU errors safely, and handles offline Macs', () => {
  const tmp = tempDir('00system-fleet-maint-');
  try {
    const cfgPath = path.join(tmp, 'fleet.json');
    fs.writeFileSync(cfgPath, JSON.stringify({
      hosts: [
        { name: 'hub', os: 'linux', ssh: null, cores: 12, hub: true, ci_host: false },
        { name: 'debian-worker', os: 'linux', ssh: 'debian-worker', cores: 8, hub: false, ci_host: true },
        { name: 'arch-worker', os: 'linux', ssh: 'arch-worker', cores: 8, hub: false, ci_host: false },
        { name: 'gpu-err-worker', os: 'linux', ssh: 'gpu-err-worker', cores: 8, hub: false, ci_host: false },
        { name: 'mac-laptop', os: 'macos', ssh: 'mac-laptop', cores: 10, hub: false, ci_host: false },
      ],
    }));

    const fixturePath = path.join(tmp, 'maint-fixture.json');
    fs.writeFileSync(fixturePath, JSON.stringify({
      // Explicitly identified Debian host with pending reboot-required
      'debian-worker': {
        reachable: true,
        os_id: 'debian',
        os_id_like: '',
        load1: 0.4,
        ci_busy: 0,
        reboot_required: true,
        gpu_present: false,
      },
      // Unsupported Arch-based distro (must NEVER fall through to apt-get or reboot)
      'arch-worker': {
        reachable: true,
        os_id: 'cachyos',
        os_id_like: 'arch',
        load1: 0.2,
        ci_busy: 0,
        reboot_required: true,
        gpu_present: false,
      },
      // Ubuntu host with generic NVIDIA error AND reboot_required: true (must investigate, NEVER plan reboot)
      'gpu-err-worker': {
        reachable: true,
        os_id: 'ubuntu',
        os_id_like: 'debian',
        load1: 0.5,
        ci_busy: 0,
        reboot_required: true,
        gpu_present: true,
        gpu_rc: 9,
        gpu_output: "NVIDIA-SMI has failed because it couldn't communicate with the NVIDIA driver.",
      },
      // Hub (Debian) with explicit driver/library version mismatch
      hub: {
        reachable: true,
        os_id: 'debian',
        os_id_like: '',
        load1: 0.3,
        ci_busy: 0,
        reboot_required: false,
        gpu_present: true,
        gpu_rc: 18,
        gpu_output: 'Failed to initialize NVML: Driver/library version mismatch',
      },
      // Offline Mac laptop
      'mac-laptop': {
        reachable: false,
        reason: 'offline',
      },
    }));

    // 1. Default run is strictly read-only: zero mutations emitted anywhere.
    const rDefault = runFleetMaint(['--config', cfgPath, '--probe-fixture', fixturePath, '--json']);
    assert.equal(rDefault.status, 0, rDefault.stderr);
    const jDefault = JSON.parse(rDefault.stdout);
    assert.equal(jDefault.mode, 'read_only');
    assert.equal(jDefault.total_mutations, 0);
    for (const h of jDefault.hosts) {
      assert.deepEqual(h.mutations, [], `Default read-only path must emit no mutations for ${h.name}`);
    }
    // Staggered order puts hub last.
    assert.equal(jDefault.hosts[jDefault.hosts.length - 1].name, 'hub');

    const byName = Object.fromEntries(jDefault.hosts.map(h => [h.name, h]));
    assert.equal(byName['arch-worker'].status, 'unsupported');
    assert.equal(byName['arch-worker'].distro_support, 'unsupported');
    assert.equal(byName['mac-laptop'].status, 'offline');
    assert.equal(byName['gpu-err-worker'].gpu_state, 'error_investigate');
    assert.equal(byName['gpu-err-worker'].needs_input, true);
    assert.match(byName['gpu-err-worker'].gpu_detail, /couldn't communicate with the NVIDIA driver/);
    assert.equal(byName.hub.gpu_state, 'driver_mismatch');
    assert.equal(byName.hub.needs_input, true);

    // 2. --apply-upgrades alone authorizes apt_upgrade ONLY on supported Debian/Ubuntu hosts, never reboots.
    const rUpgrades = runFleetMaint(['--config', cfgPath, '--probe-fixture', fixturePath, '--apply-upgrades', '--json']);
    assert.equal(rUpgrades.status, 0, rUpgrades.stderr);
    const jUpgrades = JSON.parse(rUpgrades.stdout);
    assert.equal(jUpgrades.mode, 'upgrades_only');
    const uByName = Object.fromEntries(jUpgrades.hosts.map(h => [h.name, h]));
    assert.deepEqual(uByName['debian-worker'].mutations.map(m => m.action), ['apt_upgrade']);
    assert.deepEqual(uByName['gpu-err-worker'].mutations.map(m => m.action), ['apt_upgrade']);
    assert.deepEqual(uByName.hub.mutations.map(m => m.action), ['apt_upgrade']);
    assert.deepEqual(uByName['arch-worker'].mutations, []);
    assert.deepEqual(uByName['mac-laptop'].mutations, []);

    // 3. --allow-reboot authorizes reboot ONLY on Debian/Ubuntu with /var/run/reboot-required or explicit driver mismatch.
    // Generic GPU error (gpu-err-worker), Arch-based distro (arch-worker), and offline Mac NEVER get a reboot.
    const rBoth = runFleetMaint([
      '--config', cfgPath,
      '--probe-fixture', fixturePath,
      '--apply-upgrades',
      '--allow-reboot',
      '--json',
    ]);
    assert.equal(rBoth.status, 0, rBoth.stderr);
    const jBoth = JSON.parse(rBoth.stdout);
    assert.equal(jBoth.mode, 'upgrades_and_reboot');
    const bByName = Object.fromEntries(jBoth.hosts.map(h => [h.name, h]));
    assert.deepEqual(bByName['debian-worker'].mutations.map(m => m.action), ['apt_upgrade', 'reboot']);
    assert.deepEqual(bByName.hub.mutations.map(m => m.action), ['apt_upgrade', 'reboot']);
    assert.deepEqual(bByName['gpu-err-worker'].mutations.map(m => m.action), ['apt_upgrade']);
    assert.equal(bByName['gpu-err-worker'].needs_input, true);
    assert.ok(
      bByName['gpu-err-worker'].notes.some(n => /reboot blocked while GPU error requires investigation/.test(n)),
      'gpu-err-worker should note reboot was blocked while GPU error requires investigation'
    );
    assert.deepEqual(bByName['arch-worker'].mutations, []);
    assert.deepEqual(bByName['mac-laptop'].mutations, []);

    // 4. Text output prints planned commands and clearly labels planner-only behavior.
    const rText = runFleetMaint([
      '--config', cfgPath,
      '--probe-fixture', fixturePath,
      '--apply-upgrades',
      '--allow-reboot',
    ]);
    assert.equal(rText.status, 0, rText.stderr);
    assert.match(rText.stdout, /planner only/);
    assert.match(rText.stdout, /plan \[apt_upgrade\]: ssh -o BatchMode=yes debian-worker 'sudo apt-get update/);
    assert.match(rText.stdout, /plan \[reboot\] \(\/var\/run\/reboot-required\): ssh -o BatchMode=yes debian-worker 'sudo systemctl reboot'/);
    assert.match(rText.stdout, /plan \[reboot\] \(nvidia-smi driver\/library version mismatch\): sudo systemctl reboot/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('fleet-maint.py macOS probe reports outdated brew packages and non-zero probe failures instead of false all-clear', {
  skip: process.platform === 'win32' && 'the probe commands are stubbed with shell scripts',
}, () => {
  const tmp = tempDir('00system-fleet-mac-probe-');
  try {
    const cfgPath = path.join(tmp, 'mac.json');
    fs.writeFileSync(cfgPath, JSON.stringify({
      hosts: [{ name: 'mac-local', os: 'macos', ssh: null, cores: 10, hub: false, ci_host: false }],
    }));

    const binOk = path.join(tmp, 'bin-ok');
    fs.mkdirSync(binOk);
    fs.writeFileSync(path.join(binOk, 'sw_vers'), '#!/bin/sh\necho 15.4\n', { mode: 0o755 });
    fs.writeFileSync(path.join(binOk, 'softwareupdate'), '#!/bin/sh\necho "No new software available."\nexit 0\n', { mode: 0o755 });
    fs.writeFileSync(path.join(binOk, 'brew'), '#!/bin/sh\nprintf "git\\nnode\\n"\nexit 0\n', { mode: 0o755 });

    const rOk = runFleetMaint(['--config', cfgPath, '--json'], {
      env: { ...process.env, PATH: `${binOk}:${process.env.PATH}` },
    });
    assert.equal(rOk.status, 0, rOk.stderr);
    const jOk = JSON.parse(rOk.stdout);
    const macOk = jOk.hosts[0];
    assert.equal(macOk.status, 'needs_input');
    assert.equal(macOk.needs_input, true);
    assert.deepEqual(macOk.brew_outdated, ['git', 'node']);
    assert.deepEqual(macOk.mutations, []);

    const binFail = path.join(tmp, 'bin-fail');
    fs.mkdirSync(binFail);
    fs.writeFileSync(path.join(binFail, 'sw_vers'), '#!/bin/sh\necho 15.4\n', { mode: 0o755 });
    fs.writeFileSync(path.join(binFail, 'softwareupdate'), '#!/bin/sh\necho "network timeout" >&2\nexit 1\n', { mode: 0o755 });
    fs.writeFileSync(path.join(binFail, 'brew'), '#!/bin/sh\necho "brew db locked" >&2\nexit 2\n', { mode: 0o755 });

    const rFail = runFleetMaint(['--config', cfgPath, '--json'], {
      env: { ...process.env, PATH: `${binFail}:${process.env.PATH}` },
    });
    assert.equal(rFail.status, 0, rFail.stderr);
    const jFail = JSON.parse(rFail.stdout);
    const macFail = jFail.hosts[0];
    assert.equal(macFail.status, 'needs_input');
    assert.equal(macFail.needs_input, true);
    assert.ok(macFail.notes.some(n => /softwareupdate check failed \(exit 1\)/.test(n)));
    assert.ok(macFail.notes.some(n => /brew outdated check failed \(exit 2\)/.test(n)));

    // Exit 0 with Homebrew stderr noise (e.g. API download banner) must NOT report outdated packages,
    // and HOMEBREW_NO_AUTO_UPDATE=1 must be set to stay strictly read-only.
    const binStderrNoise = path.join(tmp, 'bin-stderr-noise');
    fs.mkdirSync(binStderrNoise);
    fs.writeFileSync(path.join(binStderrNoise, 'sw_vers'), '#!/bin/sh\necho 15.4\n', { mode: 0o755 });
    fs.writeFileSync(path.join(binStderrNoise, 'softwareupdate'), '#!/bin/sh\necho "No new software available."\nexit 0\n', { mode: 0o755 });
    fs.writeFileSync(
      path.join(binStderrNoise, 'brew'),
      '#!/bin/sh\nif [ "$HOMEBREW_NO_AUTO_UPDATE" != "1" ]; then echo "missing HOMEBREW_NO_AUTO_UPDATE" >&2; exit 9; fi\necho "==> Downloading Homebrew API data" >&2\nexit 0\n',
      { mode: 0o755 }
    );

    const rNoise = runFleetMaint(['--config', cfgPath, '--json'], {
      env: { ...process.env, PATH: `${binStderrNoise}:${process.env.PATH}` },
    });
    assert.equal(rNoise.status, 0, rNoise.stderr);
    const jNoise = JSON.parse(rNoise.stdout);
    const macNoise = jNoise.hosts[0];
    assert.equal(macNoise.status, 'ok');
    assert.equal(macNoise.needs_input, false);
    assert.deepEqual(macNoise.brew_outdated, []);

    // Slow update probe timeout must report needs_input with a short message, not offline with raw script dump.
    const binSlow = path.join(tmp, 'bin-slow');
    fs.mkdirSync(binSlow);
    fs.writeFileSync(path.join(binSlow, 'sw_vers'), '#!/bin/sh\necho 15.4\n', { mode: 0o755 });
    fs.writeFileSync(path.join(binSlow, 'softwareupdate'), '#!/bin/sh\nsleep 5\nexit 0\n', { mode: 0o755 });
    fs.writeFileSync(path.join(binSlow, 'brew'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });

    const rSlow = runFleetMaint(['--config', cfgPath, '--probe-timeout', '1', '--json'], {
      env: { ...process.env, PATH: `${binSlow}:${process.env.PATH}` },
    });
    assert.equal(rSlow.status, 0, rSlow.stderr);
    const jSlow = JSON.parse(rSlow.stdout);
    const macSlow = jSlow.hosts[0];
    assert.equal(macSlow.reachable, true);
    assert.equal(macSlow.status, 'needs_input');
    assert.equal(macSlow.needs_input, true);
    assert.ok(macSlow.notes.some(n => /probe timed out after 1s/.test(n)));
    assert.ok(macSlow.notes.every(n => !/softwareupdate -l/.test(n)), 'timeout note must not dump raw probe script');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
