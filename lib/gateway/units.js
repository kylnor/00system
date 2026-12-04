'use strict';

const os = require('node:os');
const path = require('node:path');
const { owned, readFile, rootPath, writeNew, syncDir } = require('../vault/files');
const { isPathWithinDir } = require('./cloudflare');

function absolutePath(value, flag) {
  if (!value || !path.isAbsolute(value)) throw new Error(`Specify an absolute path for --${flag}.`);
  return path.resolve(value);
}

function execStart(argv) {
  const quoted = argv.map(arg => {
    if (/[\x00-\x1f\x7f]/.test(arg)) throw new Error('Unit arguments cannot contain control characters.');
    return '"' + arg.replace(/[\\"]/g, '\\$&').replace(/%/g, '%%') + '"';
  });
  // The colon prefix disables systemd's environment variable substitution.
  return 'ExecStart=:' + quoted.join(' ');
}

function installUnits({ gatewayArgs, root, state, tokenFile, cloudflared, unitDir, dryRun }) {
  const vault = absolutePath(root, 'root');
  const stateDir = absolutePath(state, 'state');
  const token = absolutePath(tokenFile, 'token-file');
  if ([vault, stateDir].some(mounted => isPathWithinDir(token, mounted))) {
    throw new Error('Keep the tunnel token file outside the vault and gateway state directory.');
  }
  const connector = absolutePath(cloudflared || '/usr/local/bin/cloudflared', 'cloudflared');
  const dir = absolutePath(unitDir || path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'systemd/user'), 'unit-dir');
  const gatewayUnit = '00system-gateway.service';
  const units = {
    [gatewayUnit]: `[Unit]
Description=00system read-only MCP gateway

[Service]
Type=exec
${execStart([process.execPath, path.resolve(__dirname, '../../index.js'), 'gateway', 'run-sandboxed', ...gatewayArgs])}
Restart=on-failure
UMask=0077

[Install]
WantedBy=default.target
`,
    '00system-cloudflared.service': `[Unit]
Description=Cloudflare Tunnel for the 00system MCP gateway
Wants=${gatewayUnit}
After=${gatewayUnit}

[Service]
Type=exec
${execStart([connector, 'tunnel', 'run', '--token-file', token])}
Restart=on-failure
UMask=0077

[Install]
WantedBy=default.target
`,
  };
  if (!dryRun) {
    rootPath(dir, true);
    const missing = Object.entries(units).filter(([name, content]) => {
      const target = path.join(dir, name);
      if (!owned(target, 'file')) return true;
      if (readFile(target) !== content) throw new Error(`Unit already exists with different content: ${target}`);
      return false;
    });
    for (const [name, content] of missing) writeNew(path.join(dir, name), content);
    syncDir(dir);
  }
  return units;
}

module.exports = { installUnits };
