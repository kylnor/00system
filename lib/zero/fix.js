'use strict';

const { VaultError } = require('../vault/schema');
const { connectHarness, defaultHarnessPaths, hasOwnedHooks } = require('../vault/connect');
const { resolveVaultRoot } = require('../config');
const { detectEnvironment, isVaultInitialized } = require('./setup');
const { initZero, runDoctor, scheduleRounds } = require('./rounds');
const { configuredArg, verifyHarness } = require('./verify');
const { APP_NAMES } = require('./easy-setup');

async function runFix(options = {}) {
  const {
    json = false,
    output = process.stdout,
    verifyImpl = verifyHarness,
    connectImpl = connectHarness,
    scheduleImpl = scheduleRounds,
    envInfo = detectEnvironment({ checkDockerDaemon: false }),
  } = options;
  const root = resolveVaultRoot(options.root);
  if (!root) throw new VaultError('00system is not set up yet. Run `00system setup`.');
  if (!isVaultInitialized(root)) {
    throw new VaultError(`Your memory folder is missing or incomplete: ${root}. If you moved it, move it back. Run \`00system setup\` only if you want a new, empty memory there.`);
  }

  const items = [];
  const add = (state, text) => items.push({ state, text });

  // Rebuilds the search index and nothing else. Changed memory files are reported, never accepted.
  let doctor = runDoctor(root, { fixSafe: true });
  if (!doctor.zero_installed) {
    initZero(root);
    doctor = runDoctor(root, { fixSafe: true });
    if (doctor.zero_installed) add('fixed', 'Restored the missing Zero files.');
    else add('problem', 'The Zero files are incomplete. Run: 00system zero doctor');
  }
  if (doctor.health.state === 'ready') add('ok', 'Memory opens and search works.');
  else add('problem', `Memory has a problem (${doctor.health.state}). Run: 00system memory health`);
  if (doctor.rounds.state !== 'clean') {
    const count = doctor.rounds.count;
    add('problem', `${count} memory ${count === 1 ? 'file needs' : 'files need'} your attention. Nothing was changed. Run: 00system zero --text, then paste the result into a new chat.`);
  }

  let connected = 0;
  for (const app of doctor.connected_harnesses) {
    const label = APP_NAMES[app.harness];
    if (app.malformed) {
      add('problem', `${label}: its settings file cannot be read, so it was left alone: ${app.config_path}`);
    } else if (!app.connected) {
      if (envInfo.harnesses[app.harness]?.installed) add('note', `${label} is installed and not connected. To connect it, run: 00system setup`);
    } else if (app.vault_match === false) {
      add('note', `${label} uses a different memory folder: ${app.configured_root}. It was left alone.`);
    } else {
      connected++;
      const before = verifyImpl(app.harness);
      if (before.ok) {
        add('ok', `${label}: connected, memory answered.`);
        continue;
      }
      // Rewriting the saved command repairs a moved Node or 00system. Capture stays as it was.
      let after;
      try {
        connectImpl(app.harness, {
          root,
          synth: configuredArg(app.harness, '--caller') || undefined,
          noHooks: !hasOwnedHooks(defaultHarnessPaths(app.harness).hooksPath),
        });
        after = verifyImpl(app.harness);
      } catch (error) {
        after = { ok: false, error: error.message };
      }
      if (after.ok) add('fixed', `${label}: reconnected. Quit and reopen it.`);
      else add('problem', `${label}: still not working. ${after.error}`);
    }
  }
  if (!connected) add('problem', 'No AI app is connected to this memory. Run: 00system setup');

  try {
    const schedule = scheduleImpl(root, 'status');
    if (schedule.scheduler_error) add('note', `Daily check: could not be read. ${schedule.scheduler_error}`);
    else if (schedule.state === 'scheduled') add('ok', 'Daily check is on.');
    else add('note', 'Daily check is off. To turn it on, run: 00system zero schedule on --notify');
  } catch (error) {
    add('note', `Daily check: could not be read. ${error.message}`);
  }

  const state = items.some(item => item.state === 'problem') ? 'attention_needed' : 'working';
  const result = { state, root, items };
  if (json) {
    output.write(`${JSON.stringify(result)}\n`);
    return result;
  }
  const tags = { ok: 'ok', fixed: 'fixed', note: 'note', problem: 'problem' };
  output.write('\n');
  for (const item of items) output.write(`  [${tags[item.state]}] ${item.text}\n`);
  output.write(state === 'working' ? '\nMemory is working.\n\n' : '\nSome things need you. Start with the first [problem] above.\n\n');
  return result;
}

module.exports = { runFix };
