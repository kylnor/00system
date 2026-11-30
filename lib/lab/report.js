'use strict';

const { escapeTerminalText } = require('./scanner');

function formatTerminalReport(report) {
  const lines = [];
  const badge = report.verdict === 'HIGH_RISK'
    ? '[HIGH RISK]'
    : report.verdict === 'CAUTION'
      ? '[CAUTION]'
      : '[CLEAN]';

  lines.push(`00system lab inspect ${badge}`);
  lines.push(`Target:    ${escapeTerminalText(report.target)} (${escapeTerminalText(report.source_type || 'local')})`);
  lines.push(`Isolation: ${report.isolated ? `disposable offline container (${escapeTerminalText(report.runtime)})` : 'LOCAL READ-ONLY STATIC (no container isolation)'}`);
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
    lines.push(`--- COVERAGE GAPS (${report.coverage_gaps_total ?? report.coverage_gaps.length}) ---`);
    for (const gap of report.coverage_gaps.slice(0, 20)) {
      const displayPath = escapeTerminalText(gap.safe_path || gap.file_ref || 'unknown');
      lines.push(`  [${gap.kind}] ${gap.file_ref} (${displayPath}) - ${escapeTerminalText(gap.reason)}`);
    }
    const totalGaps = report.coverage_gaps_total ?? report.coverage_gaps.length;
    if (totalGaps > 20) {
      lines.push(`  ... and ${totalGaps - 20} more`);
    }
  }

  lines.push('');
  lines.push(`Note: ${escapeTerminalText(report.disclaimer)}`);
  return lines.join('\n') + '\n';
}

module.exports = { formatTerminalReport };
