'use strict';

const { parseArgs } = require('node:util');
const { version } = require('../package.json');
const { resolveVaultRoot, expandHome } = require('./config');
const { openRoot, ownedRuntimeFile } = require('./vault/files');
const { audit, checkVault } = require('./vault/store');
const { detectConnectedHarnesses, readBaseline } = require('./zero/rounds');
const { ROUNDS_REPORT, readRoundsReport } = require('./zero/notice');

const usage = '00system status [--root <vault>] [--backup <separate vault snapshot>] [--json]\n';

function roundsStatus(root, strictPerms) {
  if (ownedRuntimeFile(root, ROUNDS_REPORT, strictPerms)) {
    const report = readRoundsReport(root, strictPerms);
    if (report?.state !== 'drift' || !Number.isSafeInteger(report.count) || report.count < 1 ||
        report.count < report.findings.length) return { state: 'invalid' };
    const date = Date.parse(report.checked_at);
    return { state: 'drift', count: report.count,
      checked_at: Number.isFinite(date) ? new Date(date).toISOString() : null };
  }
  const baseline = readBaseline(root, strictPerms);
  if (baseline.corrupt) return { state: 'invalid' };
  const time = Date.parse(baseline.data?.updated_at);
  if (!baseline.data?.initialized || !Number.isFinite(time) || time > Date.now()) return { state: 'unknown' };
  // The baseline is not proof that rounds ran successfully today.
  return { state: Date.now() - time > 36 * 3600_000 ? 'stale' : 'no_open_report',
    baseline_at: new Date(time).toISOString() };
}

function status(input, backup) {
  if (!input) return { version, state: 'unconfigured', next: '00system setup' };
  const { root, strictPerms } = openRoot(input, false);
  const health = checkVault(root, false);
  const rounds = roundsStatus(root, strictPerms);
  const harnesses = detectConnectedHarnesses(undefined, root).map(({ harness, connected, vault_match, malformed }) =>
    ({ harness, state: malformed ? 'invalid_config' : !connected ? 'not_detected' : vault_match === true ? 'configured' :
      vault_match === false ? 'different_vault' : 'unknown' }));
  let backupState = 'unknown';
  let backupAt = null;
  if (backup) {
    const snapshot = require('node:path').resolve(expandHome(backup));
    let manifest;
    try {
      ({ manifest } = require('./vault/backup').verifyBackup(snapshot));
    } catch {
      throw new Error('Backup verification failed. Check the path, manifest and checksums before restoring.');
    }
    const created = Date.parse(manifest.created_at);
    if (Number.isFinite(created)) backupAt = new Date(created).toISOString();
    backupState = audit(root, snapshot).state;
  }
  const needsHealth = health.state !== 'ready' || health.warnings.length > 0;
  const needsRounds = ['drift', 'invalid', 'stale'].includes(rounds.state);
  const needsBackup = backup && backupState !== 'consistent';
  const needsConfig = harnesses.some(item => ['invalid_config', 'different_vault'].includes(item.state));
  const next = needsRounds ? '00system zero rounds' : needsHealth ? '00system memory health' :
    needsBackup ? '00system memory audit --backup <snapshot>' : needsConfig ? '00system zero doctor' :
    rounds.state === 'unknown' ? '00system zero rounds' : null;
  return {
    version, state: needsHealth || needsRounds || needsBackup || needsConfig ? 'attention' : 'checked',
    memory: { state: health.state, records: health.records, quarantine: health.quarantine.length,
      warnings: health.warnings.length, issues: health.issues.length, index: health.index },
    rounds, harnesses, backup: backupState, backup_at: backupAt, gateway: 'not_probed', next,
  };
}

function format(result) {
  const lines = [`00system ${version}   ${result.state}`];
  if (result.memory) {
    const { memory, rounds } = result;
    lines.push(
      `Memory         ${memory.state} · ${memory.records} records · ${memory.quarantine} quarantined`,
      `Index          ${memory.index} · ${memory.issues} issues · ${memory.warnings} warnings`,
      `Housekeeping   ${rounds.state.replaceAll('_', ' ')}${rounds.count ? ' · ' + rounds.count + ' findings' : ''} ${rounds.checked_at || (rounds.baseline_at ? '· last baseline ' + rounds.baseline_at : '')}`.trimEnd(),
      ...result.harnesses.map(item => item.harness.padEnd(15) + (item.state === 'configured' ? 'configured, connection untested' : item.state.replaceAll('_', ' '))),
      `Atlas & crew   ${result.backup === 'unknown' ? 'backup unknown (pass --backup)' : 'backup ' + result.backup} ${result.backup_at || ''}`.trimEnd(),
      'Gateway        not probed',
    );
  }
  if (result.next) lines.push('Next           ' + result.next);
  return lines.join('\n');
}

function main(args) {
  const { values } = parseArgs({ args, options: { root: { type: 'string' }, backup: { type: 'string' },
    json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } } });
  if (values.help) return process.stdout.write(usage);
  const report = status(resolveVaultRoot(values.root), values.backup);
  process.stdout.write((values.json ? JSON.stringify(report) : format(report)) + '\n');
  if (report.state !== 'checked') process.exitCode = 2;
}

module.exports = { main, roundsStatus, status };
