'use strict';

const { escapeTerminalText } = require('./scanner');
const { isTreeLimitErrorCode } = require('./identity');

function formatTerminalReport(report) {
  const lines = [];
  const badge = report.verdict === 'HIGH_RISK'
    ? '[HIGH RISK]'
    : report.verdict === 'INCOMPLETE'
      ? '[INCOMPLETE]'
      : report.verdict === 'CAUTION'
        ? '[CAUTION]'
        : report.verdict === 'CLEAN'
          ? '[CLEAN]'
          : '[UNKNOWN]';

  lines.push(`00system lab inspect ${badge}`);
  lines.push(`Schema:    v${report.schema ?? 3} (policy: ${escapeTerminalText(report.policy_version || 'lab-policy-v1')})`);
  lines.push(`Target:    ${escapeTerminalText(report.target)} (${escapeTerminalText(report.source_type || 'local')})`);
  lines.push(`Isolation: ${report.isolated ? `disposable offline container (${escapeTerminalText(report.runtime)})` : 'LOCAL READ-ONLY STATIC (no container isolation)'}`);

  const totalGaps = report.coverage_gaps_total ?? report.coverage_gaps.length;
  const hasTreeLimitGap = Array.isArray(report.coverage_gaps) && report.coverage_gaps.some(
    g => g && isTreeLimitErrorCode(g.kind),
  );
  const limitNote = report.stats.limit_hit
    ? ', file limit reached'
    : (hasTreeLimitGap ? ', tree limit reached' : '');
  const coverageText = report.coverage_complete
    ? 'complete (0 gaps)'
    : `INCOMPLETE (${totalGaps} gaps${limitNote})`;
  lines.push(`Coverage:  ${coverageText}`);

  const ci = report.content_identity;
  const hasIdentity = Boolean(ci && ci.tree_sha256);
  if (hasIdentity) {
    lines.push(
      `Identity:  ${escapeTerminalText(ci.tree_version)} sha256:${escapeTerminalText(ci.tree_sha256)}` +
      ` (${ci.files} files, ${ci.dirs} dirs, ${ci.empty_dirs} empty, ${ci.total_bytes} bytes)`,
    );
    if (ci.source_type === 'git_url') {
      lines.push(`Git:       commit ${escapeTerminalText(ci.git_commit)} | tree ${escapeTerminalText(ci.git_tree)}`);
    } else if (ci.source_type === 'archive') {
      lines.push(`Archive:   ${escapeTerminalText(ci.archive_format)} sha256:${escapeTerminalText(ci.archive_sha256)} (${ci.archive_bytes} bytes)`);
    }
  } else {
    lines.push('Identity:  unavailable (incomplete snapshot)');
  }
  lines.push(`Receipt:   ${hasIdentity && report.receipt ? escapeTerminalText(report.receipt) : 'none (incomplete snapshot)'}`);

  lines.push(
    `Scanned:   ${report.stats.files_scanned} text files` +
    ` (${report.stats.minified_skipped} bundled/minified, ${report.stats.binaries_skipped} binaries/archives, ${report.stats.oversized_skipped} oversized)` +
    (report.stats.limit_hit ? ' [FILE LIMIT REACHED]' : ''),
  );
  lines.push(`Findings:  ${report.counts.high} high, ${report.counts.medium} medium, ${report.counts.info} info`);
  if (report.findings_truncated) {
    lines.push(`Displayed: ${report.findings.length} of ${report.findings_total} findings (${report.findings_omitted} omitted; verdict reflects all detections)`);
  }

  if (report.findings.length) {
    lines.push('');
    for (const severity of ['high', 'medium', 'info']) {
      const subset = report.findings.filter(f => f.severity === severity);
      if (!subset.length) continue;
      lines.push(`--- ${severity.toUpperCase()} (showing ${subset.length} of ${report.counts[severity] || subset.length}) ---`);
      for (const f of subset) {
        const displayPath = escapeTerminalText(f.safe_path || f.file_ref || 'unknown');
        lines.push(`  [${f.category}/${f.indicator}] ${f.file_ref} (${displayPath}):${f.line}`);
        lines.push(`    ${escapeTerminalText(f.detail)}`);
      }
    }
  }

  if (report.coverage_gaps.length) {
    lines.push('');
    lines.push(`--- COVERAGE GAPS (${totalGaps}) ---`);
    for (const gap of report.coverage_gaps.slice(0, 20)) {
      const displayPath = escapeTerminalText(gap.safe_path || gap.file_ref || 'unknown');
      lines.push(`  [${gap.kind}] ${gap.file_ref} (${displayPath}) - ${escapeTerminalText(gap.reason)}`);
    }
    if (totalGaps > 20) {
      lines.push(`  ... and ${totalGaps - 20} more`);
    }
  }

  lines.push('');
  lines.push(`Note: ${escapeTerminalText(report.disclaimer)}`);
  return lines.join('\n') + '\n';
}

module.exports = { formatTerminalReport };
