'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { VaultError } = require('../vault/schema');
const { windowsSystemTool, windowsProcessArg, windowsShellArg, samePath } = require('../platform');

const TASK_NAME = '00system-zero-rounds';

// Registered from XML because `schtasks /TR` stops at 261 characters and always skips missed runs.
// With no UserId, Task Scheduler runs the task as the user who registers it.
function taskXml({ root, nodeBin, args, hhmm, xmlEscape }) {
  return [
    '<?xml version="1.0" encoding="UTF-16"?>',
    '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
    '  <RegistrationInfo>',
    `    <Description>00system Zero daily rounds (zero-token drift check) [vault:${encodeURIComponent(root)}]</Description>`,
    '  </RegistrationInfo>',
    '  <Triggers>',
    '    <CalendarTrigger>',
    `      <StartBoundary>2026-01-01T${hhmm}:00</StartBoundary>`,
    '      <Enabled>true</Enabled>',
    '      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>',
    '    </CalendarTrigger>',
    '  </Triggers>',
    '  <Principals>',
    '    <Principal id="Author">',
    '      <LogonType>InteractiveToken</LogonType>',
    '      <RunLevel>LeastPrivilege</RunLevel>',
    '    </Principal>',
    '  </Principals>',
    '  <Settings>',
    '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>',
    '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>',
    '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>',
    '    <StartWhenAvailable>true</StartWhenAvailable>',
    '    <Enabled>true</Enabled>',
    '    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>',
    '  </Settings>',
    '  <Actions Context="Author">',
    '    <Exec>',
    `      <Command>${xmlEscape(nodeBin)}</Command>`,
    `      <Arguments>${xmlEscape(args.map(windowsProcessArg).join(' '))}</Arguments>`,
    '    </Exec>',
    '  </Actions>',
    '</Task>',
    '',
  ].join('\r\n');
}

// The task records its vault percent-encoded, because schtasks prints accented letters in the
// console code page. Returns null for a task that 00system did not write.
function taskRoot(xml) {
  try {
    return decodeURIComponent(xml.match(/\[vault:([^\]\s<]+)\]/)[1]);
  } catch {
    return null;
  }
}

function scheduleWindowsTask(action, {
  root, nodeBin, args, hhmm, dryRun, exec, canInvokeHostScheduler, xmlEscape, formatRunFailure,
}) {
  const base = { platform: 'win32', task_name: TASK_NAME };
  const skipped = 'Skipped live schtasks call for non-default homeDir or cross-platform target.';
  const schtasks = (...params) => exec(windowsSystemTool('schtasks.exe'), params, {
    encoding: 'utf8', timeout: 30_000, windowsHide: true,
  });
  const failed = result => Boolean(result.error) || result.status !== 0;
  // schtasks messages are translated, so a missing task is recognised from the full task list.
  const query = () => {
    const found = schtasks('/Query', '/TN', TASK_NAME, '/XML');
    if (!failed(found)) return { present: true, xml: String(found.stdout || '').replaceAll('\0', '') };
    const list = schtasks('/Query', '/FO', 'CSV', '/NH');
    if (failed(list)) return { error: formatRunFailure('schtasks /Query', list) };
    return String(list.stdout || '').includes(`"\\${TASK_NAME}"`)
      ? { error: formatRunFailure('schtasks /Query', found) }
      : { present: false };
  };

  // Windows holds one rounds task per user, so it can belong to another vault. A task whose vault
  // folder is gone can be replaced or removed from any vault.
  const otherVault = task => {
    if (!task.present) return null;
    const configured = taskRoot(task.xml);
    if (configured && samePath(configured, root)) return null;
    return { configured_root: configured };
  };

  const blocks = other => Boolean(other) && !(other.configured_root && !fs.existsSync(other.configured_root));

  if (action === 'status') {
    if (!canInvokeHostScheduler) {
      return { ...base, state: 'files_written_only', files_installed: null, scheduler_active: null, scheduler_error: skipped };
    }
    const task = query();
    if (task.error) {
      return { ...base, state: 'scheduler_error', files_installed: null, scheduler_active: null, scheduler_error: task.error };
    }
    const other = otherVault(task);
    if (other) return { ...base, state: 'unscheduled', files_installed: false, scheduler_active: false, ...other };
    const active = task.present && !/<Enabled>\s*false\s*<\/Enabled>/i.test(task.xml);
    return {
      ...base,
      state: !task.present ? 'unscheduled' : active ? 'scheduled' : 'files_written_only',
      files_installed: task.present,
      scheduler_active: active,
    };
  }

  if (action === 'off') {
    if (dryRun) return { ...base, state: 'dry_run' };
    if (canInvokeHostScheduler) {
      const task = query();
      if (task.error) return { ...base, state: 'scheduler_error', scheduler_error: task.error };
      const other = otherVault(task);
      if (blocks(other)) return { ...base, state: 'unscheduled', ...other };
      if (task.present) {
        const removed = schtasks('/Delete', '/TN', TASK_NAME, '/F');
        if (failed(removed)) {
          return { ...base, state: 'scheduler_error', scheduler_error: formatRunFailure('schtasks /Delete', removed) };
        }
      }
    }
    return { ...base, state: 'unscheduled' };
  }

  // Task Scheduler expands %NAME% and $(Name) inside commands and offers no escape for them.
  for (const value of [nodeBin, ...args]) {
    if (value.includes('%') || value.includes('$(')) {
      throw new VaultError(`Windows Task Scheduler cannot run a path containing % or $(: ${value}`);
    }
  }
  const content = taskXml({ root, nodeBin, args, hhmm, xmlEscape });
  let schedulerError = null;
  if (!dryRun && !canInvokeHostScheduler) schedulerError = skipped;
  if (!dryRun && canInvokeHostScheduler) {
    const task = query();
    if (task.error) return { ...base, state: 'scheduler_error', scheduler_active: false, scheduler_error: task.error };
    const other = otherVault(task);
    if (blocks(other)) {
      return {
        ...base,
        state: 'scheduler_error',
        scheduler_active: false,
        scheduler_error: other.configured_root
          ? `Daily rounds already run for another vault: ${other.configured_root}. Turn them off there first: 00system zero schedule off --root ${windowsShellArg(other.configured_root)}`
          : `A scheduled task named ${TASK_NAME} already exists and was not created by 00system.`,
        ...other,
      };
    }
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), '00system-task-'));
    try {
      const xmlPath = path.join(tempDir, 'task.xml');
      fs.writeFileSync(xmlPath, `\ufeff${content}`, { encoding: 'utf16le', flag: 'wx', mode: 0o600 });
      const created = schtasks('/Create', '/TN', TASK_NAME, '/XML', xmlPath, '/F');
      if (failed(created)) schedulerError = formatRunFailure('schtasks /Create', created);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  }
  return {
    ...base,
    state: dryRun ? 'dry_run' : schedulerError ? 'files_written_only' : 'scheduled',
    time: hhmm,
    scheduler_active: dryRun ? null : !schedulerError,
    ...(schedulerError ? { scheduler_error: schedulerError } : {}),
    task_content: content,
  };
}

module.exports = { scheduleWindowsTask, TASK_NAME };
