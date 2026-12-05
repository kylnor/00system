'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { generateKeyPairSync, sign } = require('node:crypto');
const { initialize, rootPath, readFile, owned } = require('../vault/files');
const { hash, encode } = require('../vault/schema');
const { createVault, checkVault, promote } = require('../vault/store');
const { approvalCode } = require('../vault/review');
const { acceptSignedHook } = require('../vault/capture');
const { signatureBytes } = require('../vault/attestation');
const { initRevocationState, atomicWriteJson } = require('./revocation');

const SYNTHETIC_MARKER_RELATIVE = '.00system/synthetic-probe.json';

const SYNTHS = {
  cedar: {
    soul: 'Synthetic soul for cedar.\n',
    voice: 'Synthetic voice for cedar.\n',
  },
  maple: {
    soul: 'Synthetic soul for maple.\n',
    voice: 'Synthetic voice for maple.\n',
  },
};

function isInsideDirectory(candidate, parent) {
  if (!parent || parent === path.parse(parent).root) return false;
  const resolvedCandidate = path.resolve(candidate);
  const resolvedParent = path.resolve(parent);
  return resolvedCandidate === resolvedParent || resolvedCandidate.startsWith(resolvedParent + path.sep);
}

function assertOutsideHome(targetPath) {
  const home = process.env.HOME || os.homedir();
  if (home && home !== '/nonexistent' && path.isAbsolute(home) && isInsideDirectory(targetPath, home)) {
    throw new Error('Synthetic probe vault and state directories must live outside HOME.');
  }
}

function assertSyntheticProbeVault(vaultRoot) {
  assertOutsideHome(vaultRoot);
  const root = rootPath(vaultRoot, false);
  const markerPath = path.join(root, SYNTHETIC_MARKER_RELATIVE);
  if (!owned(markerPath, 'file')) {
    throw new Error('Refusing to open vault without a valid synthetic probe marker.');
  }
  let marker;
  try {
    marker = JSON.parse(readFile(markerPath, 4096));
  } catch {
    throw new Error('Synthetic probe marker is unreadable or invalid JSON.');
  }
  if (!marker || marker.schema !== 1 || marker.synthetic_probe !== true) {
    throw new Error('Synthetic probe marker is invalid.');
  }
  return marker;
}

async function seedProbeVault({ vaultRoot, stateDir, callerName = 'remote-chatgpt' }) {
  assertOutsideHome(vaultRoot);
  assertOutsideHome(stateDir);
  const prevUmask = process.umask(0o077);
  try {
    initialize(vaultRoot, { saveConfig: false });
    const root = rootPath(vaultRoot, false);

    function writeSynth(name) {
      const dir = path.join(root, 'crew', name);
      fs.mkdirSync(dir, { mode: 0o700 });
      const { soul, voice } = SYNTHS[name];
      fs.writeFileSync(path.join(dir, 'soul.md'), soul, { mode: 0o600 });
      fs.writeFileSync(path.join(dir, 'voice.md'), voice, { mode: 0o600 });
      return { synth: name, soul: hash(soul), voice: hash(voice) };
    }

    const cedar = writeSynth('cedar');
    const maple = writeSynth('maple');
    const keys = generateKeyPairSync('ed25519');
    const publicKey = keys.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');

    const policyPath = path.join(root, 'crew/registrations.json');
    const policy = {
      schema: 1,
      owner: 'fx-owner',
      callers: [
        {
          name: 'fx-cedar',
          ...cedar,
          scopes: ['sources', 'atlas'],
          writer: { state: 'active', author: { id: 'cedar', role: 'assistant' }, authority: 'assistant_report' },
        },
        {
          name: 'fx-owner-hook',
          ...cedar,
          scopes: ['sources'],
          hook: { harness: 'codex', public_key: publicKey },
          writer: { state: 'active', channel: 'hook', author: { id: 'fx-owner', role: 'user' }, authority: 'user_statement' },
        },
        {
          name: callerName,
          ...maple,
          scopes: ['sources', 'atlas'],
        },
      ],
    };
    atomicWriteJson(policyPath, policy);

    function captureOwnerText(text, event, eventAt, source) {
      const principal = 'fx-owner-hook';
      const input = {
        schema: 1, harness: 'codex', origin: 'typed_owner',
        session: 'probe-seed-session', event, event_at: eventAt, source, text,
      };
      return acceptSignedHook(root, principal, {
        principal,
        payload: Buffer.from(JSON.stringify(input)).toString('base64'),
        signature: sign(null, signatureBytes(principal, input), keys.privateKey).toString('base64'),
      });
    }

    // Seed synthetic user statement R1 via signed hook capture.
    const r1Body = 'The orrery uses a quillfern gear.';
    const r1 = captureOwnerText(r1Body, 'fx:seed:user-1', '2030-01-10T12:00:00Z', 'fx:dialogue/1');

    // Seed synthetic assistant report R2 correcting R1.
    const cedarVault = createVault(root, 'fx-cedar');
    const r2 = cedarVault.log({
      key: 'fx:seed:assistant-1',
      kind: 'note',
      title: 'Orrery follow up',
      body: 'The assistant suggests a brassmoth bearing.',
      event_at: '2030-01-10T12:05:00Z',
      sources: ['fx:dialogue/2'],
      project: 'fxorrery',
      corrects: r1.id,
    });

    // Seed synthetic reviewed decision A1 through the real live promote route.
    const a1Meta = {
      schema: 1,
      id: 'fx-orrery-ruling',
      kind: 'decision',
      status: 'active',
      scope: 'atlas',
      author: { id: 'fx-owner', role: 'user' },
      authority: 'reviewed',
      recorded_at: '2030-01-10T12:10:00Z',
      event_at: '2030-01-10T12:10:00Z',
      title: 'Orrery ruling',
      sources: ['fx:dialogue/1', 'fx:dialogue/2'],
      project: 'fxorrery',
      rationale: 'Synthetic load trial.',
    };
    const a1Body = 'Approved: the orrery keeps the quillfern gear. Maple dissented and preferred tinwhistle.';
    const proposalText = encode(a1Meta, a1Body);
    const code = approvalCode(hash(proposalText));

    const e1 = captureOwnerText(`APPROVE ${code}`, 'fx:seed:approve-a1', '2030-01-10T12:11:00Z', 'fx:approval/1');

    const proposalDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), '00system-probe-prop-'));
    let a1;
    try {
      fs.chmodSync(proposalDir, 0o700);
      const proposalPath = path.join(proposalDir, 'a1.md');
      fs.writeFileSync(proposalPath, proposalText, { mode: 0o600 });
      a1 = promote(root, proposalPath, e1.id);
    } finally {
      fs.rmSync(proposalDir, { recursive: true, force: true });
    }

    // Retire all seeding writers: keep fx-owner-hook revoked for attestation verification,
    // revoke fx-cedar as well so ONLY the read-only remote caller remains active.
    const lockedPolicy = {
      ...policy,
      callers: policy.callers.map(entry => (entry.name === callerName ? entry : { ...entry, revoked: true })),
    };
    atomicWriteJson(policyPath, lockedPolicy);

    const health = checkVault(root, true);
    if (health.state !== 'ready') {
      throw new Error(`Seeded synthetic probe vault is not ready: ${JSON.stringify(health)}`);
    }

    const marker = {
      schema: 1,
      synthetic_probe: true,
      caller: callerName,
      created_at: new Date().toISOString(),
    };
    atomicWriteJson(path.join(root, SYNTHETIC_MARKER_RELATIVE), marker);

    const revState = initRevocationState(stateDir);

    return {
      vault_root: root,
      state_dir: rootPath(stateDir, false),
      caller: callerName,
      health,
      revocation: revState,
      records: {
        R1: { id: r1.id, version: r1.version, path: r1.path, quote: r1Body },
        R2: { id: r2.id, version: r2.version, path: r2.path, quote: 'The assistant suggests a brassmoth bearing.' },
        A1: { id: a1.id, version: a1.version, path: a1.path, quote: a1Body },
      },
    };
  } finally {
    process.umask(prevUmask);
  }
}

module.exports = {
  SYNTHETIC_MARKER_RELATIVE,
  assertOutsideHome,
  assertSyntheticProbeVault,
  seedProbeVault,
};
