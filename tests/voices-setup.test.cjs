'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const { spawnSync } = require('node:child_process');

const { initialize } = require('../lib/vault/files');
const { createVault, pinIdentities } = require('../lib/vault/store');
const { runRounds } = require('../lib/zero/rounds');
const {
  VOICES_DIR,
  loadVoiceCatalog,
  listVoices,
  resolveVoicePreset,
  showVoice,
  applyVoice,
  formatVoiceCatalogText,
} = require('../lib/zero/voices');
const {
  detectCloudSyncPath,
  detectCloudBackupDirs,
  detectEnvironment,
  parseHarnessSelection,
  runSetupWizard,
} = require('../lib/zero/setup');

const INDEX_JS = path.resolve(__dirname, '..', 'index.js');
const REPO_ROOT = path.resolve(__dirname, '..');

function tempDir(prefix = '00system-voices-test-') {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
  fs.chmodSync(dir, 0o700);
  return dir;
}

function strictTempDir(prefix = '00system-voices-strict-') {
  const rootTmp = fs.existsSync('/tmp') ? fs.realpathSync('/tmp') : fs.realpathSync(os.tmpdir());
  const dir = fs.mkdtempSync(path.join(rootTmp, prefix));
  fs.chmodSync(dir, 0o700);
  return dir;
}

function runCli(args, env = {}) {
  return spawnSync(process.execPath, ['--no-warnings=ExperimentalWarning', INDEX_JS, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...env },
  });
}

test('voice catalog validates all 23 templates, structure, size, anti-cosplay boundaries, and path safety', () => {
  const catalog = loadVoiceCatalog();
  assert.equal(catalog.schema, 1);
  assert.equal(catalog.groups.length, 7);
  assert.equal(catalog.voices.length, 23);

  const listing = listVoices();
  assert.equal(listing.count, 23);
  assert.equal(listing.voices.length, 23);

  const polymaths = listVoices({ group: 'polymaths' });
  assert.equal(polymaths.count, 5);
  assert.deepEqual(
    polymaths.voices.map(v => v.id),
    ['systems-concierge', 'tactical-copilot', 'systems-archivist', 'incident-adviser', 'evidence-analyst'],
  );
  assert.throws(() => listVoices({ group: 'nonexistent' }), /Unknown voice group/);

  const textTable = formatVoiceCatalogText(listing);
  assert.match(textTable, /Optional Voice Catalog \(23 presets\)/);
  assert.match(textTable, /systems-concierge/);
  assert.match(textTable, /chief-of-staff/);
  assert.match(textTable, /amalgam/);

  for (const meta of catalog.voices) {
    const preset = resolveVoicePreset(meta.id);
    assert.equal(preset.id, meta.id);
    assert.ok(preset.bytes >= 700 && preset.bytes <= 3000, `${meta.id} size ${preset.bytes} out of compact range`);
    assert.equal(preset.content.includes('\u2014'), false, `${meta.id} contains an em-dash`);
    assert.match(preset.content, /^# Voice: /m, `${meta.id} missing top heading`);
    assert.match(preset.content, /^## Register$/m, `${meta.id} missing Register section`);
    assert.match(preset.content, /^## Shape$/m, `${meta.id} missing Shape section`);
    assert.match(preset.content, /^## Habits$/m, `${meta.id} missing Habits section`);
    assert.match(preset.content, /^## Boundaries$/m, `${meta.id} missing Boundaries section`);
    assert.match(preset.content, /^## Samples$/m, `${meta.id} missing Samples section`);
    assert.match(preset.content, /soul\.md/, `${meta.id} missing soul.md boundary anchor`);
    assert.match(preset.content, /shared\.md/, `${meta.id} missing shared.md boundary anchor`);
    assert.equal(/\b(realtor|real estate|listing description|showing booked|MLS)\b/i.test(preset.content), false, `${meta.id} leaked real-estate lock-in`);
  }

  // Reject path traversal, filenames, and unknown slugs.
  for (const bad of ['', '../voice', '../../etc/passwd', 'systems-concierge.md', 'polymaths/systems-concierge', 'unknown-voice', 'CUSTOM/..']) {
    assert.throws(() => resolveVoicePreset(bad), /Invalid voice preset|Unknown voice preset/);
  }
  // Verify column alignment in --text table has >= 2 spaces between every id and name.
  for (const meta of catalog.voices) {
    assert.match(textTable, new RegExp(`^  ${meta.id}  +${meta.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} - `, 'm'), `${meta.id} misaligned in text table`);
    const preset = resolveVoicePreset(meta.id);
    assert.equal(/\b(comic lore|TV lore|TV characters|espionage lore|sci-fi lore|sci-fi worlds|fantasy lore|period-drama lore|medical robot|fictional butler|fictional superheroes|fictional detectives|fictional military|fictional game|fictional AI|literary character|MacBook Air)\b/i.test(preset.content), false, `${meta.id} leaked stale boundary or personal reference`);
  }
  const shown = showVoice('systems-archivist');
  assert.equal(shown.state, 'ok');
  assert.equal(shown.voice.id, 'systems-archivist');
  assert.match(shown.content, /Systems Archivist/);
  assert.ok(fs.existsSync(path.join(VOICES_DIR, 'systems-archivist.md')));
});

test('voice init, apply guards, Zero protection, pinned strict vaults, orient budget, and CLI commands', () => {
  const base = tempDir('00system-voices-apply-');
  const strictBase = strictTempDir('00system-voices-strict-');
  try {
    // 1. Invalid voice on init fails BEFORE creating directory.
    const badVault = path.join(base, 'should-not-exist');
    assert.throws(() => initialize(badVault, { synth: 'pilot', owner: 'alex', voice: '../evil', saveConfig: false }), /Invalid voice preset/);
    assert.equal(fs.existsSync(badVault), false);

    // 2. Init with synth=zero and voice preset refuses cleanly without creating vault.
    const zeroVoiceVault = path.join(base, 'zero-init-voice');
    assert.throws(() => initialize(zeroVoiceVault, { synth: 'zero', owner: 'alex', voice: 'systems-concierge', saveConfig: false }), /Cannot apply a voice preset to Zero/);
    assert.equal(fs.existsSync(zeroVoiceVault), false);

    // 3. Init with valid optional voice writes crew/<synth>/voice.md, keeps crew/zero/voice.md intact, and fits orient 32 KiB budget.
    const voicedVault = path.join(base, 'voiced-vault');
    const initRes = initialize(voicedVault, { synth: 'pilot', owner: 'alex', voice: 'systems-concierge', saveConfig: false });
    assert.equal(initRes.voice, 'systems-concierge');
    assert.match(fs.readFileSync(path.join(voicedVault, 'crew/pilot/voice.md'), 'utf8'), /# Voice: Systems Concierge/);
    assert.match(fs.readFileSync(path.join(voicedVault, 'crew/zero/voice.md'), 'utf8'), /# Zero: voice/);

    const vault = createVault(voicedVault, 'pilot');
    const oriented = vault.orient();
    assert.ok(Buffer.byteLength(JSON.stringify(oriented), 'utf8') < 32_768);
    const voiceEntry = oriented.trusted.find(t => t.path === 'crew/pilot/voice.md');
    assert.ok(voiceEntry);
    assert.match(voiceEntry.text, /Systems Concierge/);

    // 4. Plain init allows applying a preset to untouched starter voice without --force, then protects against overwrite unless --force.
    const plainVault = path.join(base, 'plain-vault');
    const plainInit = initialize(plainVault, { synth: 'assistant', owner: 'alex', saveConfig: false });
    assert.equal(plainInit.voice, 'default');
    const firstApply = applyVoice(plainVault, 'chief-of-staff');
    assert.equal(firstApply.state, 'applied');
    assert.equal(firstApply.voice, 'chief-of-staff');
    assert.equal(firstApply.synth, 'assistant');
    assert.equal(firstApply.pin_required, false);

    // Second apply without --force must refuse to clobber existing preset/custom voice.
    assert.throws(() => applyVoice(plainVault, 'candid-counsel'), /already contains custom or preset content/);
    const forcedApply = applyVoice(plainVault, 'candid-counsel', { force: true });
    assert.equal(forcedApply.voice, 'candid-counsel');
    assert.match(fs.readFileSync(path.join(plainVault, 'crew/assistant/voice.md'), 'utf8'), /# Voice: Candid Counsel/);

    // Zero protection: refuses without BOTH explicit synth='zero' and force=true.
    assert.throws(() => applyVoice(plainVault, 'terse-operator', { synth: 'zero' }), /Refusing to overwrite Zero/);
    const forcedZero = applyVoice(plainVault, 'terse-operator', { synth: 'zero', force: true });
    assert.equal(forcedZero.synth, 'zero');
    assert.equal(forcedZero.voice, 'terse-operator');

    // Unregistered synth rejected.
    assert.throws(() => applyVoice(plainVault, 'systems-concierge', { synth: 'ghost' }), /not registered/);

    // Symlinked target voice file rejected.
    const symVault = path.join(base, 'sym-vault');
    initialize(symVault, { synth: 'assistant', owner: 'alex', saveConfig: false });
    const outsideTarget = path.join(base, 'outside.md');
    fs.writeFileSync(outsideTarget, 'outside', { mode: 0o600 });
    fs.rmSync(path.join(symVault, 'crew/assistant/voice.md'));
    fs.symlinkSync(outsideTarget, path.join(symVault, 'crew/assistant/voice.md'));
    assert.throws(() => applyVoice(symVault, 'quiet-specialist', { force: true }), /Symbolic links|escapes the vault root/);

    // 5. Strict pinned vault reports pin_required: true after applying a voice.
    const strictVault = path.join(strictBase, 'strict-voiced');
    initialize(strictVault, { synth: 'assistant', owner: 'alex', mode: 'strict', saveConfig: false });
    pinIdentities(strictVault, { clear: false });
    assert.equal(runRounds(strictVault).state, 'clean');
    const strictApply = applyVoice(strictVault, 'systems-archivist');
    assert.equal(strictApply.pin_required, true);
    assert.ok(strictApply.next_steps.includes('00system memory pin'));
    assert.ok(strictApply.next_steps.includes('00system zero rounds --accept-baseline'));

    // 6. CLI commands: top-level `00system voices` and `00system zero voices` + `memory connect --voice`.
    const fakeHome = path.join(base, 'fake-home');
    fs.mkdirSync(fakeHome, { mode: 0o700 });
    const cliEnv = { HOME: fakeHome, USERPROFILE: fakeHome, 'ZEROSYSTEM_CONFIG': path.join(fakeHome, '.config/00system/config.json') };

    const listCli = runCli(['voices', 'list', '--text'], cliEnv);
    assert.equal(listCli.status, 0, listCli.stderr);
    assert.match(listCli.stdout, /Optional Voice Catalog \(23 presets\)/);

    const showCli = runCli(['zero', 'voices', 'show', 'steady-companion', '--text'], cliEnv);
    assert.equal(showCli.status, 0, showCli.stderr);
    assert.match(showCli.stdout, /# Voice: Steady Companion/);

    const cliVault = path.join(base, 'cli-vault');
    const initCli = runCli(['init', '--root', cliVault, '--synth', 'scout', '--owner', 'alex', '--voice', 'tactical-copilot'], cliEnv);
    assert.equal(initCli.status, 0, initCli.stderr);
    assert.equal(JSON.parse(initCli.stdout).voice, 'tactical-copilot');

    // Connect new synth with --voice (dry-run then live).
    const dryConn = runCli(['memory', 'connect', 'codex', '--root', cliVault, '--synth', 'builder', '--voice', 'systems-archivist', '--dry-run'], cliEnv);
    assert.equal(dryConn.status, 0, dryConn.stderr);
    const dryJson = JSON.parse(dryConn.stdout);
    assert.equal(dryJson.voice.state, 'dry_run');
    assert.equal(dryJson.voice.voice, 'systems-archivist');
    assert.equal(dryJson.hooks_state, 'off');

    const liveConn = runCli(['memory', 'connect', 'codex', '--root', cliVault, '--synth', 'builder', '--voice', 'systems-archivist'], cliEnv);
    assert.equal(liveConn.status, 0, liveConn.stderr);
    assert.equal(JSON.parse(liveConn.stdout).voice.voice, 'systems-archivist');
    assert.equal(JSON.parse(liveConn.stdout).hooks_enabled, false);
    assert.equal(JSON.parse(liveConn.stdout).hooks_state, 'off');
    const hooksPath = path.join(fakeHome, '.codex', 'hooks.json');
    assert.equal(fs.existsSync(hooksPath), false);
    const captureConn = runCli(['memory', 'connect', 'codex', '--root', cliVault, '--capture'], cliEnv);
    assert.equal(captureConn.status, 0, captureConn.stderr);
    assert.equal(JSON.parse(captureConn.stdout).hooks_enabled, true);
    assert.equal(JSON.parse(captureConn.stdout).hooks_state, 'installed');
    assert.ok(fs.existsSync(hooksPath));
    // Reconnecting without --capture reports hooks_state: 'unchanged' when hooks already exist.
    const reconnectConn = runCli(['memory', 'connect', 'codex', '--root', cliVault], cliEnv);
    assert.equal(reconnectConn.status, 0, reconnectConn.stderr);
    assert.equal(JSON.parse(reconnectConn.stdout).hooks_state, 'unchanged');
    assert.match(fs.readFileSync(path.join(cliVault, 'crew/builder/voice.md'), 'utf8'), /# Voice: Systems Archivist/);

    // Connecting again with a different --voice without --force must fail BEFORE mutating harness config.
    const conflictConn = runCli(['memory', 'connect', 'codex', '--root', cliVault, '--synth', 'builder', '--voice', 'quiet-specialist'], cliEnv);
    assert.notEqual(conflictConn.status, 0);
    assert.match(conflictConn.stderr, /already contains custom or preset content/);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
    fs.rmSync(strictBase, { recursive: true, force: true });
  }
});

test('interactive Zero setup wizard: cloud-vault guardrail, T3 Code recommendation, voice browsing, backups, and no silent drift acceptance', async () => {
  const base = tempDir('00system-setup-test-');
  const origCfgEnv = process.env['ZEROSYSTEM_CONFIG'];
  try {
    const fakeHome = path.join(base, 'home');
    fs.mkdirSync(fakeHome, { mode: 0o700 });
    const icloudRoot = path.join(fakeHome, 'Library', 'Mobile Documents', 'com~apple~CloudDocs');
    const gdriveMyDrive = path.join(fakeHome, 'Library', 'CloudStorage', 'GoogleDrive-test', 'My Drive');
    fs.mkdirSync(icloudRoot, { recursive: true, mode: 0o700 });
    fs.mkdirSync(gdriveMyDrive, { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(fakeHome, '.claude'), { mode: 0o700 });
    fs.mkdirSync(path.join(fakeHome, '.codex'), { mode: 0o700 });

    // 1. Cloud-sync detector & backup auto-detection (including suffixed CloudStorage Dropbox and plain Box).
    assert.deepEqual(detectCloudSyncPath(path.join(icloudRoot, 'my-vault')), { isCloud: true, provider: 'iCloud Drive' });
    assert.deepEqual(detectCloudSyncPath(path.join(gdriveMyDrive, 'vault')), { isCloud: true, provider: 'Google Drive' });
    assert.deepEqual(detectCloudSyncPath(path.join(fakeHome, 'Dropbox', 'vault')), { isCloud: true, provider: 'Dropbox' });
    assert.deepEqual(detectCloudSyncPath(path.join(fakeHome, 'Library', 'CloudStorage', 'Dropbox-Personal', 'vault')), { isCloud: true, provider: 'Dropbox' });
    assert.deepEqual(detectCloudSyncPath(path.join(fakeHome, 'Box', 'vault')), { isCloud: true, provider: 'Box' });
    assert.deepEqual(detectCloudSyncPath(path.join(fakeHome, 'Library', 'CloudStorage', 'Box-Work', 'vault')), { isCloud: true, provider: 'Box' });
    assert.deepEqual(detectCloudSyncPath(path.join(fakeHome, '00system-vault')), { isCloud: false, provider: null });

    const detectedCloud = detectCloudBackupDirs(fakeHome, 'darwin');
    assert.equal(detectedCloud.length, 2);
    assert.equal(detectedCloud[0].provider, 'iCloud Drive');
    assert.equal(detectedCloud[1].provider, 'Google Drive');

    const envSnapshot = detectEnvironment({
      homeDir: fakeHome,
      platform: 'darwin',
      findCommand: () => null,
      checkDockerDaemon: false,
    });
    assert.equal(envSnapshot.t3Code.installed, false);
    assert.equal(envSnapshot.harnesses.claude.installed, true);
    assert.equal(envSnapshot.harnesses.codex.installed, true);

    assert.deepEqual(parseHarnessSelection('claude,codex', ['claude', 'codex']), ['claude', 'codex']);
    assert.deepEqual(parseHarnessSelection('skip', ['claude']), []);
    assert.deepEqual(parseHarnessSelection('', ['claude', 'codex']), []);
    assert.throws(() => parseHarnessSelection('unknown'), /Unknown harness/);

    // 2. Full interactive session through simulated terminal streams!
    const cfgPath = path.join(fakeHome, '.config', '00system', 'config.json');
    process.env['ZEROSYSTEM_CONFIG'] = cfgPath;

    const stdin = new PassThrough();
    const stdout = new PassThrough();
    let transcript = '';
    stdout.on('data', chunk => { transcript += chunk.toString('utf8'); });

    const connectedCalls = [];
    const scheduledCalls = [];

    const answers = [
      path.join(icloudRoot, '00system-live'), // Step 1: tries iCloud Drive -> Zero pushes back!
      'y',                                    // Accepts keeping the live vault local
      'sam',                                  // Step 2: owner handle
      'zero',                                 // Step 2: tries 'zero' -> Zero refuses
      'pilot',                                // Step 2: valid working synth
      'list polymaths',                       // Step 3: browse polymaths group
      'show systems-concierge',                          // Step 3: inspect systems-concierge
      'systems-concierge',                               // Step 3: pick systems-concierge
      path.join(icloudRoot, '00system-live', '00system-backups'), // Step 4: explicitly choose the backup path
      'claude,codex',                         // Step 5: connect Claude and Codex
      '',                                     // Step 5: keep transcript capture off
      'y',                                    // Step 6: enable morning rounds
    ];
    for (const line of answers) stdin.write(`${line}\n`);
    stdin.end();

    const result = await runSetupWizard({
      input: stdin,
      output: stdout,
      homeDir: fakeHome,
      platform: 'darwin',
      envInfo: envSnapshot,
      connectImpl: (target, opts) => {
        connectedCalls.push({ target, opts });
        return { state: 'connected', target };
      },
      scheduleImpl: (root, mode, opts) => {
        scheduledCalls.push({ root, mode, opts });
        return { state: 'enabled', mode };
      },
    });

    const expectedLocalVault = path.join(fakeHome, '00system-vault');
    const expectedBackupDir = path.join(icloudRoot, '00system-live', '00system-backups');
    assert.equal(result.state, 'completed');
    assert.equal(result.root, expectedLocalVault);
    assert.equal(result.owner, 'sam');
    assert.equal(result.synth, 'pilot');
    assert.equal(result.voice, 'systems-concierge');
    assert.equal(result.backup_dir, expectedBackupDir);
    assert.equal(result.backup.state, 'backed_up');
    assert.equal(result.rounds.state, 'clean');
    assert.equal(result.doctor.state, 'healthy');
    assert.equal(result.t3_code_detected, false);
    assert.deepEqual(connectedCalls.map(c => c.target), ['claude', 'codex']);
    assert.ok(connectedCalls.every(c => c.opts.noHooks));
    assert.match(transcript, /readable plaintext/);
    assert.equal(scheduledCalls.length, 1);

    // Transcript must include Zero's intro, T3 Code recommendation, cloud-sync guardrail, and handoff prompt.
    assert.match(transcript, /I am Zero\./);
    assert.match(transcript, /Recommendation: install T3 Code/);
    assert.match(transcript, /Hold on\. That path is inside iCloud Drive\./);
    assert.match(transcript, /SQLite WAL/);
    assert.match(transcript, /# Voice: Systems Concierge/);
    assert.match(transcript, /House is standing\. Next step: meet Zero/);

    // Config persisted both vault and backupDir cleanly.
    const savedCfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    assert.equal(savedCfg.vault, expectedLocalVault);
    assert.equal(savedCfg.backupDir, expectedBackupDir);

    // 3. Re-running setup on an existing vault with outside drift MUST NOT silently accept that drift.
    const stray = path.join(expectedLocalVault, 'atlas/stray-edit.md');
    fs.writeFileSync(stray, 'not valid frontmatter\n', { mode: 0o600 });
    const rerun = await runSetupWizard({
      yes: true,
      json: true,
      root: expectedLocalVault,
      backup: 'skip',
      connect: 'skip',
      schedule: false,
      homeDir: fakeHome,
      platform: 'darwin',
      envInfo: envSnapshot,
      output: new PassThrough(),
    });
    assert.equal(rerun.rounds.state, 'drift');
    assert.equal(rerun.doctor.state, 'attention_needed');

    // A schedule that could not be turned on is a warning with its reason, never an [ok] line.
    const failedOutput = new PassThrough();
    const failed = await runSetupWizard({
      yes: true,
      root: expectedLocalVault,
      backup: 'skip',
      connect: 'skip',
      schedule: true,
      homeDir: fakeHome,
      platform: 'darwin',
      envInfo: envSnapshot,
      output: failedOutput,
      scheduleImpl: () => ({ state: 'scheduler_error', scheduler_error: 'Access is denied.' }),
    });
    assert.equal(failed.state, 'partial');
    const failedText = String(failedOutput.read());
    assert.match(failedText, /\[warn\] Morning rounds are not scheduled: Access is denied\./);
    assert.doesNotMatch(failedText, /\[ok\] Morning rounds/);

    // 4. Non-TTY bare `00system` prints help cleanly without blocking, and `00system setup --yes --json` runs non-interactively.
    const cliHome = path.join(base, 'cli-home');
    fs.mkdirSync(cliHome, { mode: 0o700 });
    const cliEnv = { HOME: cliHome, USERPROFILE: cliHome, 'ZEROSYSTEM_CONFIG': path.join(cliHome, '.config/00system/config.json') };
    const bareNonTty = runCli([], cliEnv);
    assert.equal(bareNonTty.status, 0, bareNonTty.stderr);
    assert.match(bareNonTty.stdout, /00system setup/);

    fs.mkdirSync(path.join(cliHome, 'Dropbox'));
    fs.mkdirSync(path.join(cliHome, '.codex'));
    const nonIntVault = path.join(base, 'nonint-vault');
    const nonIntRes = runCli([
      'setup', '--yes', '--json',
      '--root', nonIntVault,
      '--owner', 'taylor',
      '--synth', 'kestrel',
      '--voice', 'amalgam',
      '--no-schedule',
    ], cliEnv);
    assert.equal(nonIntRes.status, 0, nonIntRes.stderr);
    const parsedNonInt = JSON.parse(nonIntRes.stdout);
    assert.equal(parsedNonInt.state, 'completed');
    assert.equal(parsedNonInt.voice, 'amalgam');
    assert.equal(parsedNonInt.rounds.state, 'clean');
    assert.equal(parsedNonInt.backup, null);
    assert.deepEqual(parsedNonInt.connected, []);
    assert.deepEqual(fs.readdirSync(path.join(cliHome, 'Dropbox')), []);
    assert.deepEqual(fs.readdirSync(path.join(cliHome, '.codex')), []);
    assert.match(parsedNonInt.handoff_prompt, /00system(\.cmd)? zero orient --root/);
    const orientation = runCli(['zero', 'orient', '--root', nonIntVault], cliEnv);
    assert.equal(orientation.status, 0, orientation.stderr);
    const zeroOrientation = JSON.parse(orientation.stdout);
    assert.equal(zeroOrientation.synth, 'zero');
    assert.ok(zeroOrientation.trusted.some(t => t.path === 'crew/zero/voice.md'));

    // 5. Explicit cloud --root refuses in --yes mode unless --force is passed, and prompts in interactive mode!
    const cloudBlockedPath = path.join(base, 'Dropbox', 'blocked-vault');
    const cloudRefused = runCli([
      'setup', '--yes', '--json',
      '--root', cloudBlockedPath,
      '--backup', 'skip',
      '--connect', 'skip',
      '--no-schedule',
    ], cliEnv);
    assert.notEqual(cloudRefused.status, 0);
    assert.match(cloudRefused.stderr, /Refusing to place a live 00system vault inside Dropbox/);
    assert.equal(fs.existsSync(cloudBlockedPath), false);

    // Explicit --force overrides the non-interactive guardrail when the owner insists.
    const cloudForced = runCli([
      'setup', '--yes', '--json', '--force',
      '--root', cloudBlockedPath,
      '--backup', 'skip',
      '--connect', 'skip',
      '--no-schedule',
    ], cliEnv);
    assert.equal(cloudForced.status, 0, cloudForced.stderr);
    assert.equal(JSON.parse(cloudForced.stdout).root, cloudBlockedPath);

    // Interactive setup with explicit cloud --root still fires the guardrail and redirects on 'y'.
    const intCloudHome = path.join(base, 'int-cloud-home');
    fs.mkdirSync(intCloudHome, { mode: 0o700 });
    const intCloudCfg = path.join(intCloudHome, '.config', '00system', 'config.json');
    process.env['ZEROSYSTEM_CONFIG'] = intCloudCfg;
    const intIn = new PassThrough();
    const intOut = new PassThrough();
    let intTranscript = '';
    intOut.on('data', chunk => { intTranscript += chunk.toString('utf8'); });
    for (const line of ['y', 'casey', 'scout', 'default', 'skip', 'skip', 'n']) intIn.write(`${line}\n`);
    intIn.end();
    const intExplicitRes = await runSetupWizard({
      root: path.join(intCloudHome, 'Box', 'my-live-vault'),
      input: intIn,
      output: intOut,
      homeDir: intCloudHome,
      platform: 'darwin',
      envInfo: detectEnvironment({ homeDir: intCloudHome, platform: 'darwin', findCommand: () => null, checkDockerDaemon: false }),
    });
    assert.match(intTranscript, /Hold on\. That path is inside Box\./);
    assert.equal(intExplicitRes.root, path.join(intCloudHome, '00system-vault'));
  } finally {
    if (origCfgEnv === undefined) delete process.env['ZEROSYSTEM_CONFIG'];
    else process.env['ZEROSYSTEM_CONFIG'] = origCfgEnv;
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('npm pack allowlist ships runtime, templates/voices, docs, and excludes tests', () => {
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
  assert.ok(paths.has('index.js'));
  assert.ok(paths.has('package.json'));
  assert.ok(paths.has('README.md'));
  assert.ok(paths.has('LICENSE'));
  assert.ok(paths.has('lib/zero/voices.js'));
  assert.ok(paths.has('lib/zero/setup.js'));
  assert.ok(paths.has('templates/voices/catalog.json'));
  assert.ok(paths.has('templates/voices/systems-concierge.md'));
  assert.ok(paths.has('templates/voices/terse-operator.md'));
  assert.ok(paths.has('docs/ZERO.md'));
  assert.equal(paths.has('docs/v1-design-and-plan.md'), false);
  assert.equal([...paths].some(p => p.startsWith('tests/')), false, 'tests/ must not be shipped in npm tarball');
});

test('pre-launch polish: clean stderr without --no-warnings, init cloud guard, default synth skips zero, strict CLI flags, clean brand files', () => {
  const base = tempDir('00system-polish-test-');
  try {
    const fakeHome = path.join(base, 'home');
    fs.mkdirSync(fakeHome, { mode: 0o700 });
    const env = { ...process.env, HOME: fakeHome, USERPROFILE: fakeHome, ZEROSYSTEM_CONFIG: path.join(fakeHome, '.config/00system/config.json') };

    // 1. Bare node index.js invocations (without --no-warnings=ExperimentalWarning) emit zero SQLite ExperimentalWarning noise.
    for (const args of [['zero', '--help'], ['memory', '--help'], ['voices', 'list', '--text']]) {
      const res = spawnSync(process.execPath, [INDEX_JS, ...args], { encoding: 'utf8', env });
      assert.equal(res.status, 0, res.stderr);
      assert.equal(res.stderr, '', `Expected clean stderr for \`00system ${args.join(' ')}\`, got: ${res.stderr}`);
    }

    // 2. `00system init` refuses cloud-synced paths unless --force is passed.
    const cloudInit = path.join(base, 'Dropbox', 'live-init');
    const refusedInit = runCli(['init', '--root', cloudInit, '--no-save-config'], env);
    assert.notEqual(refusedInit.status, 0);
    assert.match(refusedInit.stderr, /Refusing to initialize a live 00system vault inside Dropbox/);
    assert.equal(fs.existsSync(cloudInit), false);
    const forcedInit = runCli(['init', '--root', cloudInit, '--force', '--no-save-config'], env);
    assert.equal(forcedInit.status, 0, forcedInit.stderr);

    // 3. `connectHarness` never defaults to caller `zero` even if `zero` is first in registrations.json.
    const zeroFirstVault = path.join(base, 'zero-first');
    initialize(zeroFirstVault, { synth: 'zero', owner: 'alex', saveConfig: false });
    const connZeroFirst = runCli(['memory', 'connect', 'codex', '--root', zeroFirstVault, '--dry-run'], env);
    assert.equal(connZeroFirst.status, 0, connZeroFirst.stderr);
    assert.equal(JSON.parse(connZeroFirst.stdout).caller, 'assistant');

    // 4. `setup --yes --connect ""` skips connections instead of connecting every detected harness.
    fs.mkdirSync(path.join(fakeHome, '.codex'), { mode: 0o700 });
    const emptyConnectVault = path.join(base, 'empty-connect');
    const emptyConnect = runCli(['setup', '--yes', '--json', '--root', emptyConnectVault, '--connect', '', '--no-schedule'], env);
    assert.equal(emptyConnect.status, 0, emptyConnect.stderr);
    assert.deepEqual(JSON.parse(emptyConnect.stdout).connected, []);

    // 5. Strict CLI flag validation rejects unknown flags in `memory`, cross-subcommand flags in `lab`, and prototype-name actions.
    const badMemFlag = runCli(['memory', 'health', '--root', emptyConnectVault, '--typo', 'foo'], env);
    assert.notEqual(badMemFlag.status, 0);
    assert.match(badMemFlag.stderr, /Unknown option for `00system memory health`: --typo/);

    const protoMem = runCli(['memory', 'constructor', '--x'], env);
    assert.notEqual(protoMem.status, 0);
    assert.match(protoMem.stderr, /Unknown memory command: constructor/);

    // The lab stops before reading its arguments on native Windows.
    const labError = pattern => process.platform === 'win32' ? /does not run on native Windows/ : pattern;
    const protoLab = runCli(['lab', 'constructor', '--x'], env);
    assert.notEqual(protoLab.status, 0);
    assert.match(protoLab.stderr, labError(/Unknown lab command: constructor/));

    const badLabInspect = runCli(['lab', 'inspect', '--net', emptyConnectVault], env);
    assert.notEqual(badLabInspect.status, 0);
    assert.match(badLabInspect.stderr, labError(/Unknown option for `00system lab inspect`: --net/));

    const badLabShell = runCli(['lab', 'shell', '--json', emptyConnectVault], env);
    assert.notEqual(badLabShell.status, 0);
    assert.match(badLabShell.stderr, labError(/Unknown option for `00system lab shell`: --json/));

    // 5b. Commands that actually load `node:sqlite` also emit empty stderr without `--no-warnings=ExperimentalWarning`.
    for (const args of [
      ['memory', 'health', '--root', emptyConnectVault],
      ['zero', 'orient', '--root', emptyConnectVault],
    ]) {
      const res = spawnSync(process.execPath, [INDEX_JS, ...args], { encoding: 'utf8', env });
      assert.equal(res.status, 0, res.stderr);
      assert.equal(res.stderr, '', `Expected clean stderr for SQLite-backed \`00system ${args.join(' ')}\`, got: ${res.stderr}`);
    }

    // 6. Brand text assets have zero em-dashes, zero Factory leftovers, and zero ~/00-system paths.
    for (const rel of ['brand/BRAND-GUIDE.md', 'brand/tokens.json', 'brand/brand-sheet.html', 'brand/svg/00system-og-card.svg']) {
      const text = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
      assert.equal(text.includes('\u2014'), false, `${rel} contains an em-dash`);
      assert.equal(/\bFactory\b|~\/00-system/i.test(text), false, `${rel} still contains stale Factory or ~/00-system copy`);
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
