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
const EXAMPLE_CONFIG = path.join(SKILL_DIR, 'references', 'fleet.example.json');

function tempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runFleetPick(args) {
  return spawnSync('python3', [FLEET_PICK, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: 15_000,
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

  const mode = fs.statSync(FLEET_PICK).mode;
  assert.ok((mode & 0o111) !== 0, 'scripts/fleet-pick.py must be executable');
});

test('fleet.example.json is valid and ships in npm pack allowlist', () => {
  const cfg = JSON.parse(fs.readFileSync(EXAMPLE_CONFIG, 'utf8'));
  assert.equal(typeof cfg.hub_penalty, 'number');
  assert.ok(Array.isArray(cfg.ci_processes) && cfg.ci_processes.length >= 1);
  assert.ok(Array.isArray(cfg.hosts) && cfg.hosts.length === 3);
  assert.deepEqual(cfg.hosts.map(h => h.name).sort(), ['builder-1', 'hub', 'mac-workstation']);

  const packed = spawnSync('npm', ['pack', '--dry-run', '--json'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: 15_000,
  });
  assert.equal(packed.status, 0, packed.stderr);
  const info = JSON.parse(packed.stdout);
  const pkgInfo = Array.isArray(info) ? info[0] : Object.values(info)[0];
  const paths = new Set(pkgInfo.files.map(f => f.path));
  assert.ok(paths.has('skills/zero-fleet-management/SKILL.md'));
  assert.ok(paths.has('skills/zero-fleet-management/scripts/fleet-pick.py'));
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

    // 7. Rejects unsafe process names in ci_processes.
    const badCfg = path.join(tmp, 'bad.json');
    fs.writeFileSync(badCfg, JSON.stringify({
      ci_processes: ['Runner.Worker; rm -rf /'],
      hosts: [{ name: 'hub', os: 'linux', ssh: null, cores: 4 }],
    }));
    const rBad = runFleetPick(['--config', badCfg]);
    assert.equal(rBad.status, 1);
    assert.match(rBad.stderr, /Invalid 'ci_processes'/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
