'use strict';

function oneLine(str) {
  return String(str || '').replace(/[\r\n]+/g, ' ').trim();
}

/**
 * Render a compact, scannable GROUND_TRUTH.md (~150-250 lines max).
 */
function renderGroundTruth(graph, options = {}) {
  const decisions = Array.isArray(options.decisions) ? options.decisions : [];
  const lines = [];

  lines.push(`# Ground Truth: ${oneLine(graph.repoName)}`);
  lines.push('');
  lines.push(`- **HEAD:** \`${oneLine(graph.headSha || 'untracked')}\` (${oneLine(graph.branch || 'no-git')})`);
  lines.push(`- **Generated:** ${graph.generatedAt} (schema v${graph.schemaVersion}, confidence: \`EXTRACTED\`)`);
  lines.push(
    `- **Scope:** ${graph.stats.filesScanned} files, ${graph.stats.nodes} nodes, ${graph.stats.edges} edges, ` +
    `${graph.stats.routes} routes/entrypoints, ${graph.stats.tables} tables, ${graph.stats.envVars} env vars`,
  );
  lines.push('');

  // 1. Top 15 God Nodes
  lines.push('## Top 15 God Nodes (High-Blast-Radius Hubs)');
  if (graph.godNodes.length === 0) {
    lines.push('_No internal import hubs detected._');
  } else {
    lines.push('| File | Importers (non-test / total) | Outgoing |');
    lines.push('| --- | ---: | ---: |');
    for (const node of graph.godNodes) {
      lines.push(`| \`${node.path}\` | ${node.nonTestInDegree} / ${node.inDegree} | ${node.outDegree} |`);
    }
  }
  lines.push('');

  // 2. Routes, APIs & Workers
  const apiRoutes = graph.routes.filter(r => r.kind === 'api');
  const pageRoutes = graph.routes.filter(r => r.kind === 'page');
  const pyMains = graph.routes.filter(r => r.kind === 'python-main');

  lines.push('## Routes & Entrypoints');
  if (graph.workers.length > 0) {
    lines.push('### Workers');
    for (const w of graph.workers.slice(0, 15)) {
      const extras = [];
      if (w.mainFile) extras.push(`main: \`${oneLine(w.mainFile)}\``);
      if (w.crons.length) extras.push(`crons: ${w.crons.map(oneLine).join(', ')}`);
      if (w.routes.length) extras.push(`routes: ${w.routes.slice(0, 3).map(oneLine).join(', ')}`);
      lines.push(`- **${oneLine(w.name)}** (\`${oneLine(w.configFile)}\`)${extras.length ? ` - ${extras.join('; ')}` : ''}`);
    }
    if (graph.workers.length > 15) {
      lines.push(`- _...and ${graph.workers.length - 15} more workers in \`graph.json\`._`);
    }
    lines.push('');
  }

  const MAX_API_LINES = 35;
  if (apiRoutes.length > 0) {
    lines.push(`### API Routes (${apiRoutes.length})`);
    for (const r of apiRoutes.slice(0, MAX_API_LINES)) {
      lines.push(`- \`${r.methods.join(',')}\` \`${r.route}\` → \`${r.file}\``);
    }
    if (apiRoutes.length > MAX_API_LINES) {
      lines.push(`- _...and ${apiRoutes.length - MAX_API_LINES} more API routes in \`graph.json\`._`);
    }
    lines.push('');
  }

  const MAX_PAGE_LINES = 25;
  if (pageRoutes.length > 0) {
    lines.push(`### Pages (${pageRoutes.length})`);
    for (const r of pageRoutes.slice(0, MAX_PAGE_LINES)) {
      lines.push(`- \`${r.route}\` → \`${r.file}\``);
    }
    if (pageRoutes.length > MAX_PAGE_LINES) {
      lines.push(`- _...and ${pageRoutes.length - MAX_PAGE_LINES} more pages in \`graph.json\`._`);
    }
    lines.push('');
  }

  if (pyMains.length > 0) {
    lines.push(`### Python Entrypoints (${pyMains.length})`);
    for (const r of pyMains.slice(0, 10)) {
      lines.push(`- \`${r.file}\``);
    }
    if (pyMains.length > 10) {
      lines.push(`- _...and ${pyMains.length - 10} more Python entrypoints._`);
    }
    lines.push('');
  }

  if (graph.workers.length === 0 && graph.routes.length === 0) {
    lines.push('_No web routes, workers, or CLI entrypoints detected._');
    lines.push('');
  }

  // 3. DB Tables -> Readers / Writers
  const MAX_TABLES = 35;
  lines.push(`## DB Tables → Readers / Writers (${graph.tables.length})`);
  if (graph.tables.length === 0) {
    lines.push('_No SQL tables or `.from(...)` references detected._');
  } else {
    // Prioritize tables with code usage, then schema-only tables
    const sortedTables = [...graph.tables].sort((a, b) => {
      const aUse = a.writers.length + a.readers.length + a.refs.length;
      const bUse = b.writers.length + b.readers.length + b.refs.length;
      return (bUse - aUse) || a.name.localeCompare(b.name);
    });
    lines.push('| Table | RLS | Writers | Readers | Top Files |');
    lines.push('| --- | :---: | ---: | ---: | --- |');
    for (const t of sortedTables.slice(0, MAX_TABLES)) {
      const rls = t.rlsEnabled ? `yes (${t.policiesCount})` : (t.policiesCount > 0 ? `pol:${t.policiesCount}` : 'no');
      const sampleFiles = Array.from(new Set([...t.writers, ...t.readers, ...t.refs])).slice(0, 2);
      const filesCol = sampleFiles.length
        ? sampleFiles.map(f => `\`${f}\``).join(', ')
        : (t.definedIn[0] ? `_schema: \`${t.definedIn[0]}\`_` : '_none_');
      lines.push(`| \`${t.name}\` | ${rls} | ${t.writers.length} | ${t.readers.length + t.refs.length} | ${filesCol} |`);
    }
    if (sortedTables.length > MAX_TABLES) {
      lines.push(`_...and ${sortedTables.length - MAX_TABLES} more tables. Query any table with \`00system map table <name>\`._`);
    }
  }
  lines.push('');

  // 4. Referenced Env Vars (names only)
  lines.push(`## Referenced Env Vars (${graph.envVars.length}, names only)`);
  if (graph.envVars.length === 0) {
    lines.push('_No environment variables referenced in scanned code._');
  } else {
    const MAX_ENV_SHOW = 80;
    const shown = graph.envVars.slice(0, MAX_ENV_SHOW).map(e => `\`${e.name}\` (${e.fileCount})`);
    lines.push(shown.join(', '));
    if (graph.envVars.length > MAX_ENV_SHOW) {
      lines.push(`_...and ${graph.envVars.length - MAX_ENV_SHOW} more in \`graph.json\`._`);
    }
  }
  lines.push('');

  // 5. Optional Active Decisions (from Atlas)
  if (options.atlasRequested) {
    lines.push(`## Active Decisions (from Atlas: \`${options.projectSlug}\`)`);
    if (decisions.length === 0) {
      lines.push('_No active reviewed decisions found for this project._');
    } else {
      for (const d of decisions.slice(0, 15)) {
        const dateTag = oneLine(d.eventAt || d.recordedAt || '').slice(0, 10);
        const dateSuffix = dateTag ? ` (${dateTag})` : '';
        const summary = oneLine(d.summary);
        lines.push(`- **${oneLine(d.id)}**${dateSuffix}: ${oneLine(d.title)}${summary ? ` - ${summary}` : ''}`);
      }
      if (decisions.length > 15) {
        lines.push(`- _...and ${decisions.length - 15} more active decisions in Atlas._`);
      }
    }
    lines.push('');
  }

  lines.push('---');
  lines.push('_Drill down: `00system map callers <file|symbol>` · `00system map blast <file>` · `00system map table <name>` · `00system map status`_');
  lines.push('');

  // Safety guard: flatten any embedded newlines and enforce <= 250 lines strictly
  const flatLines = lines.join('\n').split('\n');
  if (flatLines.length > 250) {
    const trimmed = flatLines.slice(0, 247);
    trimmed.push('');
    trimmed.push('_Truncated to stay within 250-line budget; full graph is in `graph.json`._');
    return trimmed.join('\n') + '\n';
  }

  return flatLines.join('\n');
}

module.exports = {
  renderGroundTruth,
};
