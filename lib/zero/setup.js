'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const readline = require('node:readline');
const { spawnSync } = require('node:child_process');
const { VaultError, slug, checked } = require('../vault/schema');
const { initialize, openRoot } = require('../vault/files');
const { connectHarness } = require('../vault/connect');
const { backupVault } = require('../vault/backup');
const { expandHome, readConfig, saveConfig, resolveVaultRoot } = require('../config');
const { initZero, runRounds, runDoctor, scheduleRounds, buildHandoff } = require('./rounds');
const { listVoices, showVoice, resolveVoicePreset, applyVoice, formatVoiceCatalogText } = require('./voices');
const { enableCoding, disableCoding, codingStatus } = require('../coding/manage');
const {
  DEFAULT_MAX_ROUNDS,
  MIN_ROUNDS,
  MAX_ROUNDS,
  parseMaxRounds,
  codingSettings,
  assertConfigWritable,
  saveCodingSettings,
} = require('../coding/settings');

const CLOUD_SYNC_PATTERNS = [
  { provider: 'iCloud Drive', test: p => /(?:^|\/)(?:library\/mobile documents\/com~apple~clouddocs|icloud drive)(?:\/|$)/i.test(p) },
  { provider: 'Google Drive', test: p => /(?:^|\/)(?:library\/cloudstorage\/googledrive[^/]*|google drive|my drive)(?:\/|$)/i.test(p) },
  { provider: 'Dropbox', test: p => /(?:^|\/)(?:library\/cloudstorage\/dropbox[^/]*|dropbox[^/]*)(?:\/|$)/i.test(p) },
  { provider: 'OneDrive', test: p => /(?:^|\/)(?:library\/cloudstorage\/onedrive[^/]*|onedrive[^/]*)(?:\/|$)/i.test(p) },
  { provider: 'Box', test: p => /(?:^|\/)(?:library\/cloudstorage\/box[^/]*|box sync|box)(?:\/|$)/i.test(p) },
];

function commandOnPath(cmd, env = process.env) {
  const probe = process.platform === 'win32' ? 'where' : 'which';
  const res = spawnSync(probe, [cmd], { encoding: 'utf8', env, timeout: 2000 });
  if (res.status === 0 && res.stdout && res.stdout.trim()) {
    return res.stdout.trim().split(/\r?\n/)[0];
  }
  return null;
}

function safeExists(filePath) {
  try {
    return fs.existsSync(filePath);
  } catch {
    return false;
  }
}

function sanitizeSlugDefault(raw, fallback) {
  const cleaned = String(raw || '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^[^a-z0-9]+/, '')
    .slice(0, 40);
  if (cleaned && slug.safeParse(cleaned).success) return cleaned;
  return fallback;
}

function defaultInteractiveVaultRoot(homeDir = os.homedir()) {
  return path.join(homeDir, '00system-vault');
}

function detectCloudSyncPath(inputPath) {
  if (!inputPath || typeof inputPath !== 'string') {
    return { isCloud: false, provider: null };
  }
  const normalized = path.resolve(expandHome(inputPath)).replace(/\\/g, '/');
  for (const rule of CLOUD_SYNC_PATTERNS) {
    if (rule.test(normalized)) {
      return { isCloud: true, provider: rule.provider };
    }
  }
  return { isCloud: false, provider: null };
}

function detectCloudBackupDirs(homeDir = os.homedir(), platform = process.platform) {
  const found = [];
  if (platform === 'darwin') {
    const icloudRoot = path.join(homeDir, 'Library', 'Mobile Documents', 'com~apple~CloudDocs');
    if (safeExists(icloudRoot)) {
      found.push({
        provider: 'iCloud Drive',
        root: icloudRoot,
        suggestedBackupDir: path.join(icloudRoot, '00system-backups'),
      });
    }
    const cloudStorage = path.join(homeDir, 'Library', 'CloudStorage');
    if (safeExists(cloudStorage)) {
      try {
        for (const entry of fs.readdirSync(cloudStorage, { withFileTypes: true })) {
          if (!entry.isDirectory()) continue;
          if (/^GoogleDrive/i.test(entry.name)) {
            const gRoot = path.join(cloudStorage, entry.name);
            const myDrive = path.join(gRoot, 'My Drive');
            const targetRoot = safeExists(myDrive) ? myDrive : gRoot;
            found.push({
              provider: 'Google Drive',
              root: targetRoot,
              suggestedBackupDir: path.join(targetRoot, '00system-backups'),
            });
          } else if (/^Dropbox/i.test(entry.name)) {
            const dRoot = path.join(cloudStorage, entry.name);
            found.push({
              provider: 'Dropbox',
              root: dRoot,
              suggestedBackupDir: path.join(dRoot, '00system-backups'),
            });
          } else if (/^OneDrive/i.test(entry.name)) {
            const oRoot = path.join(cloudStorage, entry.name);
            found.push({
              provider: 'OneDrive',
              root: oRoot,
              suggestedBackupDir: path.join(oRoot, '00system-backups'),
            });
          } else if (/^Box/i.test(entry.name)) {
            const bRoot = path.join(cloudStorage, entry.name);
            found.push({
              provider: 'Box',
              root: bRoot,
              suggestedBackupDir: path.join(bRoot, '00system-backups'),
            });
          }
        }
      } catch {
        // Ignore unreadable CloudStorage directories.
      }
    }
  }

  for (const [provider, rel] of [
    ['Google Drive', 'Google Drive'],
    ['Dropbox', 'Dropbox'],
    ['OneDrive', 'OneDrive'],
    ['Box', 'Box'],
    ['Box', 'Box Sync'],
  ]) {
    const candidate = path.join(homeDir, rel);
    if (safeExists(candidate) && !found.some(item => item.root === candidate)) {
      found.push({
        provider,
        root: candidate,
        suggestedBackupDir: path.join(candidate, '00system-backups'),
      });
    }
  }
  return found;
}

function detectEnvironment({
  homeDir = os.homedir(),
  platform = process.platform,
  env = process.env,
  findCommand = commandOnPath,
  checkDockerDaemon = true,
} = {}) {
  // T3 Code detection
  const t3Paths = [
    path.join(homeDir, '.t3'),
    ...(platform === 'darwin'
      ? [
        '/Applications/T3 Code.app',
        '/Applications/T3 Code (Beta).app',
        path.join(homeDir, 'Applications', 'T3 Code.app'),
        path.join(homeDir, 'Applications', 'T3 Code (Beta).app'),
      ]
      : []),
  ];
  const t3Bin = findCommand('t3-code', env) || findCommand('t3', env);
  const t3FoundPath = t3Bin || t3Paths.find(safeExists) || null;

  // Claude Code detection
  const claudeBin =
    findCommand('claude', env) ||
    [path.join(homeDir, '.local', 'bin', 'claude'), '/opt/homebrew/bin/claude', '/usr/local/bin/claude'].find(safeExists) ||
    null;
  const claudeConfigured = safeExists(path.join(homeDir, '.claude')) || safeExists(path.join(homeDir, '.claude.json'));

  // Codex detection
  const codexBin =
    findCommand('codex', env) ||
    ['/opt/homebrew/bin/codex', '/usr/local/bin/codex', path.join(homeDir, '.local', 'bin', 'codex')].find(safeExists) ||
    null;
  const codexConfigured = safeExists(path.join(homeDir, '.codex'));

  // Antigravity / Gemini detection
  const geminiBin = findCommand('gemini', env);
  const antigravityApp = platform === 'darwin'
    ? ['/Applications/Antigravity.app', '/Applications/Antigravity IDE.app'].find(safeExists) || null
    : null;
  const antigravityDir = safeExists(path.join(homeDir, '.gemini', 'antigravity'));
  const antigravityInstalled = Boolean(geminiBin || antigravityApp || antigravityDir);

  // Docker / Podman (optional, for 00system lab)
  const dockerBin = findCommand('docker', env) || findCommand('podman', env);
  let dockerReachable = false;
  if (dockerBin && checkDockerDaemon) {
    const probe = spawnSync(dockerBin, ['info'], { stdio: 'ignore', timeout: 2000, env });
    dockerReachable = probe.status === 0;
  }

  const cloudBackups = detectCloudBackupDirs(homeDir, platform);

  return {
    platform,
    homeDir,
    t3Code: {
      installed: Boolean(t3FoundPath),
      path: t3FoundPath,
    },
    harnesses: {
      claude: { installed: Boolean(claudeBin || claudeConfigured), binary: claudeBin, connectable: true },
      codex: { installed: Boolean(codexBin || codexConfigured), binary: codexBin, connectable: true },
      antigravity: { installed: antigravityInstalled, binary: geminiBin || antigravityApp, connectable: true },
    },
    docker: {
      installed: Boolean(dockerBin),
      reachable: dockerReachable,
      binary: dockerBin,
    },
    cloudBackups,
  };
}

function isVaultInitialized(dirPath) {
  return safeExists(path.join(dirPath, 'vault.json')) && safeExists(path.join(dirPath, 'crew', 'registrations.json'));
}

function suggestCloudBackupTarget(enteredPath) {
  const resolved = path.resolve(expandHome(enteredPath));
  if (/backups?$/i.test(path.basename(resolved))) return resolved;
  return path.join(resolved, '00system-backups');
}

function formatToolRow(label, installed, note) {
  const tag = installed ? '[installed]' : '[not found]';
  return `  ${tag.padEnd(12)} ${label}${note ? ` (${note})` : ''}`;
}

function parseHarnessSelection(raw, detectedNames) {
  const clean = String(raw || '').trim().toLowerCase();
  if (!clean || clean === 'skip' || clean === 'none' || clean === 'no' || clean === 'n') return [];
  if (clean === 'all') return detectedNames.length ? [...detectedNames] : ['claude', 'codex', 'antigravity'];
  const valid = new Set(['claude', 'codex', 'antigravity']);
  const aliases = { 'claude-code': 'claude', t3: 'antigravity', 't3-antigravity': 'antigravity', gemini: 'antigravity' };
  const picked = [];
  for (const part of clean.split(/[,\s]+/).filter(Boolean)) {
    const mapped = aliases[part] || part;
    if (!valid.has(mapped)) {
      throw new VaultError(`Unknown harness '${part}'. Use claude, codex, antigravity, all, or skip.`);
    }
    if (!picked.includes(mapped)) picked.push(mapped);
  }
  return picked;
}

function createPrompter(input, output) {
  const rl = readline.createInterface({
    input,
    output: input.isTTY ? output : undefined,
    terminal: Boolean(input.isTTY),
  });
  const queuedLines = [];
  const waitingResolvers = [];
  let closed = false;

  rl.on('line', line => {
    if (waitingResolvers.length) {
      const next = waitingResolvers.shift();
      next.resolve(line);
    } else {
      queuedLines.push(line);
    }
  });
  rl.on('close', () => {
    closed = true;
    while (waitingResolvers.length) {
      const next = waitingResolvers.shift();
      next.reject(new VaultError('Setup cancelled before completion.'));
    }
  });

  return {
    async question(promptText) {
      output.write(promptText);
      if (queuedLines.length) {
        return queuedLines.shift();
      }
      if (closed) {
        throw new VaultError('Setup cancelled before completion.');
      }
      return new Promise((resolve, reject) => {
        waitingResolvers.push({ resolve, reject });
      });
    },
    close() {
      rl.close();
    },
  };
}

async function runSetupWizard(options = {}) {
  const {
    yes = false,
    json = false,
    root: explicitRoot = null,
    owner: explicitOwner = null,
    synth: explicitSynth = null,
    voice: explicitVoice = null,
    backup: explicitBackup = null,
    connect: explicitConnect = null,
    capture = false,
    coding: explicitCoding = undefined,
    maxReviewRounds: explicitMaxRounds = undefined,
    schedule: explicitSchedule = undefined,
    scheduleTime = '08:00',
    notify = true,
    input = process.stdin,
    output = process.stdout,
    envInfo = null,
    homeDir = os.homedir(),
    platform = process.platform,
    connectImpl = connectHarness,
    scheduleImpl = scheduleRounds,
    backupImpl = backupVault,
  } = options;

  const detected = envInfo || detectEnvironment({ homeDir, platform });
  const explicitCap = explicitMaxRounds === undefined ? undefined : parseMaxRounds(explicitMaxRounds);
  const write = text => {
    if (!json) output.write(text);
  };
  const writeln = (text = '') => write(`${text}\n`);

  const interactive = !yes;
  let prompter = null;
  if (interactive) {
    prompter = createPrompter(input, output);
  }

  async function ask(prompt, defaultValue = '') {
    if (!prompter) return defaultValue;
    const suffix = defaultValue ? ` [${defaultValue}]` : '';
    const answer = await prompter.question(`${prompt}${suffix}: `);
    const trimmed = answer.trim();
    return trimmed === '' ? defaultValue : trimmed;
  }

  async function askYesNo(prompt, defaultYes = true) {
    if (!prompter) return defaultYes;
    const hint = defaultYes ? '[Y/n]' : '[y/N]';
    while (true) {
      const answer = (await prompter.question(`${prompt} ${hint}: `)).trim().toLowerCase();
      if (!answer) return defaultYes;
      if (answer === 'y' || answer === 'yes') return true;
      if (answer === 'n' || answer === 'no') return false;
      writeln('Please answer y or n.');
    }
  }

  try {
    // Intro from Zero
    writeln('');
    writeln('=== Double Zero System (00system) ===');
    writeln('');
    writeln('I am Zero. I set up the Double Zero System house and keep it in working order.');
    writeln('Three rooms, zero background LLM cost:');
    writeln('  1. memory  - local Markdown vault with SQLite FTS5 search and optional hook capture');
    writeln('  2. zero    - daily zero-token drift checks (rounds), doctor, and crew setup');
    writeln('  3. lab     - optional disposable offline container to inspect untrusted repos');
    writeln('');

    // Environment scan + T3 Code recommendation
    writeln('Checking your machine:');
    writeln(formatToolRow('T3 Code', detected.t3Code.installed, detected.t3Code.installed ? 'recommended desktop hub ready' : 'recommended desktop hub'));
    writeln(formatToolRow('Claude Code', detected.harnesses.claude.installed, detected.harnesses.claude.binary || ''));
    writeln(formatToolRow('Codex', detected.harnesses.codex.installed, detected.harnesses.codex.binary || ''));
    writeln(formatToolRow('Antigravity / Gemini', detected.harnesses.antigravity.installed, detected.harnesses.antigravity.binary || ''));
    writeln(formatToolRow('Docker / Podman', detected.docker.installed, detected.docker.installed ? (detected.docker.reachable ? 'daemon reachable, lab ready' : 'CLI found, daemon stopped') : 'optional, only needed for 00system lab'));
    if (detected.cloudBackups.length) {
      writeln(`  [detected]   Cloud backup storage: ${detected.cloudBackups.map(c => c.provider).join(', ')}`);
    }
    writeln('');

    if (!detected.t3Code.installed) {
      writeln('Recommendation: install T3 Code for the cleanest experience.');
      writeln('  Why: T3 Code keeps your daily coding threads separate from Zero\'s house-maintenance');
      writeln('  window, and automatically picks up your connected Claude Code, Codex, and Gemini tools.');
      writeln('  It is optional. You can finish setup without it.');
      writeln('');
    } else {
      writeln('T3 Code is installed. After connecting a harness, check for the Memory server in a fresh session.');
      writeln('');
    }

    // Step 1: Vault path + cloud-sync guardrail
    const existingConfigured = resolveVaultRoot();
    const defaultVault = explicitRoot
      ? path.resolve(expandHome(explicitRoot))
      : (existingConfigured || defaultInteractiveVaultRoot(homeDir));

    let vaultRoot = defaultVault;
    let redirectedBackupDir = null;

    async function enforceCloudGuardrail(candidatePath) {
      const cloudCheck = detectCloudSyncPath(candidatePath);
      if (!cloudCheck.isCloud) {
        return { root: candidatePath, redirectedBackup: null };
      }
      if (options.force) {
        writeln(`Warning: ${candidatePath} is inside ${cloudCheck.provider} (proceeding due to --force).`);
        return { root: candidatePath, redirectedBackup: null };
      }
      if (!interactive) {
        if (explicitRoot) {
          throw new VaultError(
            `Refusing to place a live 00system vault inside ${cloudCheck.provider} (${candidatePath}): SQLite WAL, atomic lockfiles, and cloud placeholders can corrupt live vaults. Keep --root on local disk and pass --backup "${suggestCloudBackupTarget(candidatePath)}" instead, or pass --force to override.`,
          );
        }
        return {
          root: defaultInteractiveVaultRoot(homeDir),
          redirectedBackup: suggestCloudBackupTarget(candidatePath),
        };
      }
      writeln('');
      writeln(`Hold on. That path is inside ${cloudCheck.provider}.`);
      writeln('Do not put a live 00system vault inside a cloud-synced folder:');
      writeln('  1. SQLite WAL (.00system/index.sqlite) can corrupt when cloud daemons sync -wal/-shm non-atomically.');
      writeln('  2. Atomic lockfiles and renames can conflict or stall on FileProvider/FUSE mounts.');
      writeln('  3. Cloud eviction (such as .icloud stubs) trips morning rounds with false deletions.');
      writeln(`Better trade: keep the live vault local at ${defaultInteractiveVaultRoot(homeDir)} and choose separately whether to back up to ${cloudCheck.provider}.`);
      const keepLocal = await askYesNo(
        `Keep live vault local (${defaultInteractiveVaultRoot(homeDir)})?`,
        true,
      );
      if (keepLocal) {
        const localRoot = defaultInteractiveVaultRoot(homeDir);
        const backupTarget = suggestCloudBackupTarget(candidatePath);
        writeln(`Good call. Live vault: ${localRoot}`);
        writeln(`Suggested backup target: ${backupTarget}`);
        return { root: localRoot, redirectedBackup: backupTarget };
      }
      throw new VaultError('Choose a local vault path, or pass --force to use the cloud-synced location.');
    }

    if (interactive && !explicitRoot) {
      writeln('Step 1 of 7: Vault location');
      writeln('Keep your live vault on local disk. Cloud folders belong on backups, not live SQLite WAL.');
      const entered = await ask('Local vault path', defaultVault);
      const resolved = path.resolve(expandHome(entered));
      const guarded = await enforceCloudGuardrail(resolved);
      vaultRoot = guarded.root;
      redirectedBackupDir = guarded.redirectedBackup;
      writeln('');
    } else {
      const guarded = await enforceCloudGuardrail(vaultRoot);
      vaultRoot = guarded.root;
      redirectedBackupDir = guarded.redirectedBackup;
    }

    const alreadyInitialized = isVaultInitialized(vaultRoot);

    // Step 2: Owner & primary synth
    let defaultOwnerName = 'owner';
    try {
      defaultOwnerName = sanitizeSlugDefault(os.userInfo().username, 'owner');
    } catch {
      defaultOwnerName = 'owner';
    }
    let owner = explicitOwner ? checked(slug, explicitOwner, 'Invalid owner name.') : defaultOwnerName;
    let synth = explicitSynth ? checked(slug, explicitSynth, 'Invalid synth name.') : 'assistant';

    if (!alreadyInitialized && interactive) {
      writeln('Step 2 of 7: Owner & primary synth');
      while (!explicitOwner) {
        const rawOwner = await ask('Your owner handle (lowercase letters, digits, - or _)', owner);
        const parsed = slug.safeParse(rawOwner);
        if (parsed.success) {
          owner = parsed.data;
          break;
        }
        writeln('Invalid handle. Use lowercase letters, numbers, hyphens, or underscores (e.g. alex).');
      }
      while (!explicitSynth) {
        const rawSynth = await ask('Primary assistant synth name (Zero gets his own separate room)', synth);
        const parsed = slug.safeParse(rawSynth);
        if (!parsed.success) {
          writeln('Invalid synth name. Use lowercase letters, numbers, hyphens, or underscores (e.g. assistant).');
          continue;
        }
        if (parsed.data === 'zero') {
          writeln("Zero already has his own separate room (`crew/zero/`). Pick a different name for your working synth.");
          continue;
        }
        synth = parsed.data;
        break;
      }
      writeln('');
    } else if (!alreadyInitialized && synth === 'zero') {
      throw new VaultError("Primary working synth cannot be 'zero'; Zero already owns `crew/zero/`.");
    }

    // Step 3: Optional voice catalog
    let selectedVoice = null;
    if (explicitVoice && String(explicitVoice).trim().toLowerCase() !== 'default' && String(explicitVoice).trim().toLowerCase() !== 'plain') {
      selectedVoice = resolveVoicePreset(explicitVoice).id;
    } else if (interactive && !explicitVoice) {
      writeln('Step 3 of 7: Optional voice preset');
      writeln('Your synth starts with a clean default voice.md you can edit anytime.');
      writeln('Or pick one of 23 optional communication registers (tone and habits only, never cosplay).');
      writeln('Type `list` to browse, `show <id>` to read one, a preset id (e.g. amalgam, systems-concierge, chief-of-staff, candid-counsel), or Enter for default.');
      while (true) {
        const answer = await ask('Voice preset (`default`, `list`, `show <id>`, or `<id>`)', 'default');
        const lower = answer.toLowerCase();
        if (lower === 'default' || lower === 'plain' || lower === 'skip' || lower === 'none') {
          selectedVoice = null;
          break;
        }
        if (lower === 'list' || lower.startsWith('list ')) {
          const group = lower === 'list' ? undefined : answer.slice(5).trim();
          try {
            writeln('');
            write(formatVoiceCatalogText(listVoices({ group })));
          } catch (error) {
            writeln(error.message);
          }
          continue;
        }
        if (lower.startsWith('show ')) {
          const idArg = answer.slice(5).trim();
          try {
            const shown = showVoice(idArg);
            writeln('');
            writeln(shown.content.trim());
            writeln('');
          } catch (error) {
            writeln(error.message);
          }
          continue;
        }
        try {
          const preset = resolveVoicePreset(answer);
          selectedVoice = preset.id;
          writeln(`Selected voice preset: ${preset.name} (${preset.id}).`);
          break;
        } catch (error) {
          writeln(error.message);
        }
      }
      writeln('');
    }

    // A backup is a plaintext copy and requires a destination chosen in this run.
    const backupChoice = explicitBackup ?? 'skip';
    let backupDir = /^(skip|none)$/i.test(backupChoice) ? null : path.resolve(expandHome(backupChoice));
    const backupOverlapsVault = dir => dir === vaultRoot ||
      dir.startsWith(vaultRoot + path.sep) || vaultRoot.startsWith(dir + path.sep);
    if (interactive && explicitBackup === null) {
      writeln('Step 4 of 7: Backups');
      writeln('A backup copies vault files, including any captured conversations, as readable plaintext.');
      writeln('SHA-256 checks integrity. A cloud folder sends the copy to your cloud provider.');
      const suggestions = new Set([redirectedBackupDir, readConfig().backupDir,
        ...detected.cloudBackups.map(item => item.suggestedBackupDir)].filter(Boolean));
      for (const dir of suggestions) writeln(`  Suggested location: ${dir}`);
      while (true) {
        const answer = await ask('Backup directory (type a path to make a copy)', 'skip');
        if (/^(skip|none)$/i.test(answer)) break;
        const candidate = path.resolve(expandHome(answer));
        if (backupOverlapsVault(candidate)) {
          writeln('Backup directory must be outside the vault root. Choose a different path or type skip.');
          continue;
        }
        backupDir = candidate;
        break;
      }
      writeln('');
    }
    if (backupDir && backupOverlapsVault(backupDir)) {
      throw new VaultError('Backup directory must be outside the vault root.');
    }

    // Step 5: Harness connections
    const detectedConnectable = ['claude', 'codex', 'antigravity'].filter(name => detected.harnesses[name]?.installed);
    let harnessesToConnect = [];
    if (explicitConnect !== null) {
      harnessesToConnect = parseHarnessSelection(explicitConnect, detectedConnectable);
    } else if (interactive) {
      writeln('Step 5 of 7: Connect AI tools');
      const detectedLabel = detectedConnectable.length ? detectedConnectable.join(', ') : 'none detected';
      writeln(`Detected harnesses: ${detectedLabel}. (Available: claude, codex, antigravity)`);
      while (true) {
        const rawConnect = await ask('Connect harnesses (comma list, `all`, or `skip`)', 'skip');
        try {
          harnessesToConnect = parseHarnessSelection(rawConnect, detectedConnectable);
          break;
        } catch (error) {
          writeln(error.message);
        }
      }
      writeln('');
    }
    let enableCapture = capture;
    if (interactive && !enableCapture && harnessesToConnect.some(target => target !== 'antigravity')) {
      writeln('Capture hooks save prompts and assistant replies to readable files in your vault.');
      writeln('Connected models can receive saved content when they use Memory. Keep capture off for sensitive work.');
      enableCapture = await askYesNo('Enable transcript capture for the selected Codex and Claude Code tools?', false);
    }

    // Step 6: Coding guardrails. Off unless asked for, so non-coders never see PR rules.
    const priorCoding = alreadyInitialized ? codingSettings(vaultRoot) : null;
    let codingChoice = explicitCoding;
    let codingCap = explicitCap;
    if (codingChoice === undefined && interactive) {
      writeln('Step 6 of 7: Coding guardrails');
      if (priorCoding?.enabled) {
        writeln(`Already on (review cap ${priorCoding.maxReviewRounds}). Turn off with \`00system coding disable\`.`);
      } else if (await askYesNo('Do you use AI agents to write code or open pull requests? Enable Coding Guardrails', false)) {
        codingChoice = true;
        const defaultCap = String(priorCoding?.maxReviewRounds ?? DEFAULT_MAX_ROUNDS);
        while (codingCap === undefined) {
          const answer = await ask(`Review-round cap per pull request or branch (${MIN_ROUNDS}-${MAX_ROUNDS})`, defaultCap);
          try {
            codingCap = parseMaxRounds(answer);
          } catch {
            writeln(`Enter a whole number from ${MIN_ROUNDS} to ${MAX_ROUNDS}.`);
          }
        }
      }
      writeln('');
    }

    // Step 7: Morning rounds schedule choice
    let enableSchedule = false;
    if (explicitSchedule !== undefined) {
      enableSchedule = Boolean(explicitSchedule);
    } else if (interactive) {
      writeln('Step 7 of 7: Daily zero-token morning rounds');
      writeln('Morning rounds checks for drift, missing files, or stale backups once a day using zero LLM tokens.');
      enableSchedule = await askYesNo(`Install daily morning rounds schedule at ${scheduleTime}?`, true);
      writeln('');
    } else {
      enableSchedule = false;
    }

    // Setup saves its own config first, so a config the guardrails must refuse is checked now.
    if (codingChoice === true || (codingChoice === false && priorCoding?.enabled)) assertConfigWritable();

    // Execute setup cleanly
    writeln('Applying house setup...');
    let initResult = null;
    let voiceResult = null;
    if (!alreadyInitialized) {
      initResult = initialize(vaultRoot, {
        synth,
        owner,
        voice: selectedVoice,
        mode: 'local',
        saveConfig: true,
      });
      writeln(`  [ok] Vault initialized at ${initResult.root} (synth: ${initResult.synth}, voice: ${initResult.voice})`);
    } else {
      openRoot(vaultRoot);
      saveConfig({ vault: vaultRoot });
      initResult = initZero(vaultRoot);
      writeln(`  [ok] Existing vault verified at ${vaultRoot} (Zero: ${initResult.state})`);
      if (selectedVoice) {
        let applyForce = Boolean(options.force);
        try {
          voiceResult = applyVoice(vaultRoot, selectedVoice, { synth: explicitSynth || undefined, force: applyForce });
          writeln(`  [ok] Applied voice preset '${voiceResult.voice}' to ${voiceResult.path}`);
        } catch (error) {
          if (interactive && !applyForce && /already contains custom or preset content/i.test(error.message)) {
            const confirmOverwrite = await askYesNo(`Overwrite existing voice file with '${selectedVoice}'?`, false);
            if (confirmOverwrite) {
              voiceResult = applyVoice(vaultRoot, selectedVoice, { synth: explicitSynth || undefined, force: true });
              writeln(`  [ok] Applied voice preset '${voiceResult.voice}' to ${voiceResult.path}`);
            } else {
              writeln('  [skip] Kept existing voice.md unchanged.');
            }
          } else {
            throw error;
          }
        }
      }
    }

    // Backup configuration + initial verified snapshot in a timestamped subfolder inside backupDir
    let backupResult = null;
    if (backupDir) {
      const stamp = `${new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)}-${randomUUID().slice(0, 6)}`;
      const snapshotOut = path.join(backupDir, `backup-${stamp}`);
      try {
        backupResult = backupImpl(vaultRoot, snapshotOut);
        saveConfig({ backupDir });
        writeln(`  [ok] Verified backup saved to ${backupResult.output || snapshotOut}`);
      } catch (error) {
        backupResult = { state: 'error', error: error.message, target: snapshotOut };
        writeln(`  [warn] Initial backup failed (${error.message}); backupDir was not saved.`);
        backupDir = null;
      }
    }

    // Coding guardrails go in before connecting, so new connections pick up the guard hook.
    let codingResult = null;
    let codingEnabled = Boolean(priorCoding?.enabled);
    const guardReports = new Map();
    try {
      if (codingChoice === true) {
        codingResult = enableCoding(vaultRoot, { homeDir, maxReviewRounds: codingCap });
        codingEnabled = true;
        for (const report of codingResult.harnesses) guardReports.set(report.harness, report);
        writeln(`  [ok] Coding guardrails on (review cap ${codingResult.max_review_rounds}); rules in crew/coding.md`);
        if (codingResult.rules.guide === 'kept_custom') {
          writeln('  [note] Kept your edited crew/coding.md unchanged.');
        }
      } else if (codingChoice === false && priorCoding?.enabled) {
        codingResult = disableCoding(vaultRoot, { homeDir });
        codingEnabled = false;
        writeln('  [ok] Coding guardrails off');
      } else if (!alreadyInitialized && codingSettings(vaultRoot)?.enabled) {
        // A setting left over from an earlier vault at this path must not leak into a new one.
        saveCodingSettings(vaultRoot, { enabled: false, maxReviewRounds: DEFAULT_MAX_ROUNDS });
      }
    } catch (error) {
      codingResult = { state: 'error', error: error.message };
      writeln(`  [warn] Could not change coding guardrails: ${error.message}`);
    }

    // Connect selected harnesses
    const connectedHarnesses = [];
    for (const target of harnessesToConnect) {
      try {
        const res = connectImpl(target, {
          root: vaultRoot,
          synth: alreadyInitialized ? (explicitSynth || undefined) : synth,
          noHooks: !enableCapture,
          guardHook: codingEnabled,
        });
        connectedHarnesses.push({ target, state: res.state || 'connected', detail: res });
        if (res.guard_note) guardReports.set(target, { harness: target, guard_hook: res.guard_hook, guard_note: res.guard_note });
        const hookStatus = target === 'antigravity' || res.hooks_state === 'unavailable'
          ? 'capture hooks unavailable'
          : (res.hooks_enabled || res.hooks_state === 'installed'
            ? 'capture hooks installed'
            : (res.hooks_state === 'unchanged' ? 'capture hooks unchanged' : 'capture hooks off'));
        writeln(`  [ok] Connected ${target} (MCP server, ${hookStatus})`);
      } catch (error) {
        connectedHarnesses.push({ target, state: 'error', error: error.message });
        writeln(`  [warn] Could not connect ${target}: ${error.message}`);
      }
    }

    if (codingEnabled) {
      // Tools connected on an earlier run still count, even when this run connects none.
      try {
        for (const report of codingStatus(vaultRoot, { homeDir }).harnesses) {
          if (!guardReports.has(report.harness)) guardReports.set(report.harness, report);
        }
      } catch (error) {
        writeln(`  [warn] Could not read guard hook state: ${error.message}`);
      }
      for (const report of guardReports.values()) writeln(`  [note] ${report.harness}: ${report.guard_note}`);
      if (!guardReports.size) {
        writeln('  [note] No tool is connected yet, so coding guardrails are rules-only (prompt-governed) for now.');
      }
    }
    if (codingResult?.next_steps?.length) {
      writeln(`  [note] After reviewing the coding rule changes, run: ${codingResult.next_steps.join(' && ')}`);
    }

    // Schedule morning rounds if opted in
    let scheduleResult = null;
    if (enableSchedule) {
      try {
        scheduleResult = scheduleImpl(vaultRoot, 'on', { time: scheduleTime, notify });
        writeln(`  [ok] Morning rounds schedule: ${scheduleResult.state} (${scheduleTime})`);
      } catch (error) {
        scheduleResult = { state: 'error', error: error.message };
        writeln(`  [warn] Could not enable morning rounds schedule: ${error.message}`);
      }
    }

    // Initial baseline rounds + doctor verification (never silently auto-accepts pre-existing drift)
    const roundsResult = runRounds(vaultRoot, {
      backupDir: backupDir || undefined,
    });
    const doctorResult = runDoctor(vaultRoot, { backupDir: backupDir || undefined });
    writeln(`  [${roundsResult.state === 'clean' ? 'ok' : 'warn'}] Initial rounds: ${roundsResult.state} (${roundsResult.files_checked} files checked)`);
    writeln(`  [${doctorResult.state === 'healthy' ? 'ok' : 'warn'}] Doctor check: ${doctorResult.state}`);
    if (voiceResult?.next_steps?.length) {
      writeln(`  [note] After reviewing changes, run: ${voiceResult.next_steps.join(' && ')}`);
    }
    writeln('');

    // Meet Zero handoff
    const handoff = buildHandoff(
      vaultRoot,
      'I just finished setup. Introduce yourself and confirm the vault is ready.',
    );

    writeln('House is standing. Next step: meet Zero in a clean thread.');
    writeln('In a fresh thread with terminal access, paste:');
    writeln('');
    writeln(`  ${handoff.prompt}`);
    writeln('');
    writeln('Useful commands anytime:');
    writeln('  00system voices list --text         Browse or swap optional voice presets');
    writeln('  00system zero doctor                Check vault health and connected tools');
    writeln('  00system zero rounds                Run a zero-token drift check');
    if (backupDir) {
      writeln('  00system memory backup --out <new-snapshot-directory>');
    }
    writeln('');

    const hadPartialFailure =
      backupResult?.state === 'error' ||
      codingResult?.state === 'error' ||
      connectedHarnesses.some(c => c.state === 'error') ||
      scheduleResult?.state === 'error' ||
      scheduleResult?.state === 'files_written_only' ||
      scheduleResult?.state === 'scheduler_error';

    const summary = {
      state: hadPartialFailure ? 'partial' : 'completed',
      root: vaultRoot,
      already_initialized: alreadyInitialized,
      owner,
      synth: alreadyInitialized ? (explicitSynth || null) : synth,
      voice: selectedVoice || 'default',
      backup_dir: backupDir,
      backup: backupResult,
      t3_code_detected: detected.t3Code.installed,
      connected: connectedHarnesses,
      coding: codingResult?.state === 'error'
        ? codingResult
        : {
          state: codingEnabled ? 'enabled' : 'disabled',
          ...(codingEnabled ? {
            max_review_rounds: codingSettings(vaultRoot).maxReviewRounds,
            harnesses: [...guardReports.values()],
          } : {}),
          ...(codingResult?.next_steps?.length ? { next_steps: codingResult.next_steps } : {}),
        },
      schedule: scheduleResult,
      rounds: { state: roundsResult.state, files_checked: roundsResult.files_checked, count: roundsResult.count },
      doctor: { state: doctorResult.state },
      handoff_prompt: handoff.prompt,
      orient_command: handoff.orient_command,
    };

    if (json) {
      output.write(JSON.stringify(summary) + '\n');
    }
    return summary;
  } finally {
    if (prompter) prompter.close();
  }
}

module.exports = {
  detectCloudSyncPath,
  detectCloudBackupDirs,
  detectEnvironment,
  defaultInteractiveVaultRoot,
  parseHarnessSelection,
  runSetupWizard,
};
