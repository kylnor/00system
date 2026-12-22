'use strict';

const os = require('node:os');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const { VaultError } = require('../vault/schema');
const { connectHarness, defaultHarnessPaths, disconnectHarness, hasOwnedHooks } = require('../vault/connect');
const { expandHome, resolveVaultRoot } = require('../config');
const {
  runSetupWizard,
  detectEnvironment,
  isVaultInitialized,
  sanitizeSlugDefault,
  createPrompter,
  parseHarnessSelection,
  defaultInteractiveVaultRoot,
} = require('./setup');
const { configuredArg, verifyHarness } = require('./verify');

const APP_NAMES = { claude: 'Claude', codex: 'Codex', antigravity: 'Gemini' };

// The name goes into a rules file every AI app reads, so keep it to characters names use.
function cleanName(value) {
  return String(value || '')
    .normalize('NFC')
    .replace(/[^\p{L}\p{M}\p{N} .'\u2019-]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 60)
    .trim();
}

function ownerId(name) {
  const plain = name.normalize('NFKD').replace(/[\p{M}'\u2019]/gu, '');
  return sanitizeSlugDefault(plain, 'owner');
}

const isSaving = app => hasOwnedHooks(defaultHarnessPaths(app).hooksPath);

async function runEasySetup(options = {}) {
  const {
    json = false,
    yes = false,
    input = process.stdin,
    output = process.stdout,
    homeDir = os.homedir(),
    platform = process.platform,
    setup = {},
    verifyImpl = verifyHarness,
    setupImpl = runSetupWizard,
  } = options;
  const say = (text = '') => { if (!json) output.write(`${text}\n`); };
  const envInfo = options.envInfo || detectEnvironment({ homeDir, platform, checkDockerDaemon: false });
  const root = setup.root ? path.resolve(expandHome(setup.root)) : (resolveVaultRoot() || defaultInteractiveVaultRoot(homeDir));
  const existing = isVaultInitialized(root);
  const found = Object.keys(APP_NAMES).filter(app => envInfo.harnesses[app]?.installed);
  const targets = setup.connect === undefined || setup.connect === null ? found : parseHarnessSelection(setup.connect, found);
  const canSave = targets.filter(app => app !== 'antigravity');
  const alreadySaving = canSave.length > 0 && canSave.every(isSaving);

  let name = cleanName(options.name);
  if (options.name !== undefined && !name) throw new VaultError('That name has no letters or numbers in it. Try another.');
  let { capture } = options;
  const needsName = !existing && !name;
  const needsCapture = capture === undefined && canSave.length > 0 && !alreadySaving;

  say();
  say('This gives your AI apps one shared memory, kept on this computer.');
  say();
  say(found.length ? `Found: ${found.map(app => APP_NAMES[app]).join(', ')}` : 'No AI apps found yet.');
  say();

  if (needsName || needsCapture) {
    if (json || yes) {
      throw new VaultError('Setup needs answers. Add --name "Ann" and either --capture or --no-capture.');
    }
    const prompter = createPrompter(input, output);
    try {
      while (!name && needsName) {
        name = cleanName(await prompter.question('What should I call you? '));
      }
      if (needsCapture) {
        say();
        say('Your AI apps can save what you say and what they answer, so each one can look it up later.');
        say('Conversations are saved as plain text files on this computer. Anyone who can open your files');
        say('can read them, and an AI app sees the parts it looks up.');
        while (capture === undefined) {
          const answer = (await prompter.question('Save your conversations? (yes or no) ')).trim().toLowerCase();
          if (answer === 'y' || answer === 'yes') capture = true;
          else if (answer === 'n' || answer === 'no') capture = false;
          else say('Please type yes or no.');
        }
      }
    } finally {
      prompter.close();
    }
    say();
  }
  capture = capture ?? alreadySaving;

  const connectImpl = (target, opts) => {
    const current = configuredArg(target, '--root');
    const sameVault = current && path.resolve(current) === path.resolve(opts.root);
    if (current && !sameVault && !setup.connect) {
      throw new VaultError(`it already uses a different memory folder, ${current}. To switch it, run: 00system memory connect ${target}`);
    }
    // Connecting without hooks leaves old ones in place, so a "no" has to remove them first.
    const caller = sameVault ? configuredArg(target, '--caller') : null;
    if (!capture && isSaving(target)) disconnectHarness(target);
    return connectHarness(target, { ...opts, synth: setup.synth || caller || opts.synth });
  };

  say('Setting up...');
  const summary = await setupImpl({
    ...setup,
    yes: true,
    json: true,
    output: new PassThrough().resume(),
    homeDir,
    platform,
    envInfo,
    root: setup.root || null,
    owner: setup.owner || (name ? ownerId(name) : null),
    ownerName: name || null,
    connect: targets.length ? targets.join(',') : 'skip',
    connectImpl,
    capture,
  });

  const apps = summary.connected.map(item => {
    const label = APP_NAMES[item.target];
    if (item.state === 'error') return { app: item.target, label, ok: false, error: item.error };
    const check = verifyImpl(item.target);
    return { app: item.target, label, ok: check.ok, ...(check.ok ? {} : { error: check.error }), saving: item.detail?.hooks_enabled || item.detail?.hooks_state === 'unchanged' };
  });
  const working = apps.filter(app => app.ok);
  const scheduleError = summary.schedule?.scheduler_error || summary.schedule?.error || null;
  const failed = apps.length > working.length || summary.backup?.state === 'error';
  const approveHooks = apps.some(app => app.app === 'codex' && app.ok && app.saving);
  const steps = [];
  if (working.length) {
    steps.push('Quit and reopen your AI apps, including T3 Code. They load memory when they start.');
    if (approveHooks) {
      steps.push('In Codex, type /hooks and approve the 00system hooks. Codex saves nothing until you do.');
    }
    steps.push(`Try it. In a new ${working[0].label} chat, say: Remember that my favorite food is tacos.`);
    steps.push(`Then open a new ${(working[1] || working[0]).label} chat and ask: Check your memory. What is my favorite food?`);
  }

  const result = {
    state: failed ? 'partial' : 'completed',
    root: summary.root,
    already_initialized: summary.already_initialized,
    name: summary.already_initialized ? null : name,
    apps,
    saving_conversations: apps.some(app => app.saving),
    daily_check: summary.schedule ? (scheduleError ? 'failed' : 'on') : 'off',
    ...(scheduleError ? { daily_check_error: scheduleError } : {}),
    rounds: summary.rounds,
    next_steps: steps,
  };
  if (json) {
    output.write(`${JSON.stringify(result)}\n`);
    return result;
  }

  say();
  for (const app of apps) {
    say(app.ok ? `  ${app.label}: connected, memory answered` : `  ${app.label}: not working. ${app.error}`);
  }
  if (summary.backup?.state === 'error') say(`  Backup: failed. ${summary.backup.error}`);
  say(`  Saving conversations: ${result.saving_conversations ? 'yes' : 'no'}`);
  if (scheduleError) say(`  Daily check: could not be turned on. ${scheduleError}`);
  else if (summary.schedule) say('  Daily check: on');
  say(`  Your memory folder: ${summary.root}`);
  if (summary.rounds.state !== 'clean') say('  Some memory files changed outside 00system. Run 00system fix for details.');
  say();
  if (!apps.length) {
    say('Memory is ready, and no AI app is connected to it. Install Claude or Codex, sign in, then run: 00system setup');
  } else if (!working.length) {
    say('Memory is ready, but no AI app could use it. Run: 00system fix');
  } else {
    say(result.name ? `You're set, ${result.name}. Next:` : "You're set. Next:");
    steps.forEach((text, i) => say(`  ${i + 1}. ${text}`));
    say();
    say('If something stops working, run: 00system fix');
  }
  say();
  return result;
}

module.exports = { runEasySetup, cleanName, ownerId, APP_NAMES };
