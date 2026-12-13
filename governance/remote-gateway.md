# Remote Memory Gateway

The gateway serves Streamable HTTP MCP at `/mcp` on a loopback address. Cloudflare
Tunnel provides HTTPS and Cloudflare Access Managed OAuth handles client discovery,
registration, and sign-in. The gateway checks Cloudflare's signed assertion,
matches its email to an allowed local caller, and checks revocation on every
request. Remote clients receive the same `orient`, `recall_search`, and `recall_read`
tools as local MCP clients. The gateway refuses callers with write authority.

## Live vault setup

Use Linux with Node 22.16+ on 22.x or Node 24+ (SQLite FTS5 required), Bubblewrap (`/usr/bin/bwrap`), and cloudflared. Choose
absolute paths for the vault, a dedicated gateway state directory outside the
vault, and a private operator directory outside both. Use one state directory
per vault. The gateway mounts only `vault.json`, `atlas/`, `sources/`, and `crew/`
from the live vault. It serves those files read-only, with a cleared environment
and `HOME=/nonexistent`. Searches reconcile a separate FTS5 index in
`$STATE/index/`. The vault's own `.00system/` stays outside the sandbox.

Register a dedicated caller and initialize its gateway state. In a strict vault,
pin the existing identities with `00system memory pin` if needed.

```sh
00system gateway register --root "$VAULT" --caller remote-reader
00system gateway init-state --state "$STATE"
```

Provision a dedicated Access app, allow policy, and tunnel. Keep the scoped
Cloudflare API token in a private env file with the key `CLOUDFLARE_API_TOKEN`.
The command writes a provisioning receipt and a separate tunnel token file.

```sh
00system gateway deploy-cf --live \
  --zone example.com --hostname memory.example.com --tunnel 00system-memory \
  --origin http://127.0.0.1:48271 --email owner@example.com \
  --state "$STATE" --receipt "$OPS/cloudflare.json" \
  --token-env "$OPS/cloudflare.env" --token-file "$OPS/tunnel-token"
```

Managed OAuth allows the following callback URIs by default.

- `https://chatgpt.com/connector_platform_oauth_redirect`
- `https://chatgpt.com/connector/oauth/*`
- `https://claude.ai/api/mcp/auth_callback`
- `https://claude.com/api/mcp/auth_callback`

Supply one or more `--redirect-uri <https-uri>` flags to replace the list.
Live gateways can run indefinitely. To impose a deadline, pass the same
`--expires-at <iso>` to provisioning and to the gateway launch or unit command.
The deadline in the provisioning receipt is informational. The gateway enforces
the launch deadline, and teardown removes edge resources.

Use the Access team domain and audience from the receipt. To run in the
foreground, use `gateway run-sandboxed` with the gateway flags below and run
`cloudflared tunnel run --token-file "$OPS/tunnel-token"` in another process.
Preview the units before configuring persistent services.

```sh
00system gateway install-units --live --root "$VAULT" --state "$STATE" \
  --port 48271 --public-host memory.example.com \
  --access-team example.cloudflareaccess.com --access-aud "$ACCESS_AUD" \
  --allow owner@example.com=remote-reader --token-file "$OPS/tunnel-token" \
  --cloudflared /usr/local/bin/cloudflared --dry-run
```

Remove `--dry-run` to write the two units under `$XDG_CONFIG_HOME/systemd/user`
or `~/.config/systemd/user`. Use `--unit-dir` to write elsewhere. The command
leaves activation to the operator. Both units restart on failure and the tunnel
unit references only the token file path.

```sh
systemctl --user daemon-reload
systemctl --user enable --now 00system-gateway.service 00system-cloudflared.service
00system gateway create-dns-cf --receipt "$OPS/cloudflare.json" --token-env "$OPS/cloudflare.env"
```

Once the gateway and tunnel are running and DNS resolves, add
`https://memory.example.com/mcp` as a custom MCP connector in ChatGPT or Claude
and complete the Access sign-in for the allowed email.

## Synthetic probe

Use an empty disposable directory outside your home for the vault and a
separate state directory. `gateway seed-probe --root "$VAULT" --state "$STATE"`
creates synthetic records and an initial caller named `remote-chatgpt`.
Omit `--live` when provisioning and launching the probe. Provisioning records
a 72-hour deadline by default. Pass the receipt's `expires_at` to
`run-sandboxed --expires-at` to enforce that deadline at the origin.
Probe mode requires the synthetic marker and refuses a vault or state directory
under the operator's home.

## Revoke and remove access

Revoke a single caller locally with the following command.

```sh
00system gateway revoke --state "$STATE" --root "$VAULT" --caller remote-reader
```

The next authenticated request for that caller returns HTTP 401 without record
content. Use `--all` to block every mapping, or `--email`, `--sub`, or
`--before` to revoke matching assertions. A gateway restart validates
every mapping, so remove revoked mappings from the launch arguments before
restarting. To revoke local access and Cloudflare tokens in one command, use `revoke-cf`.

```sh
00system gateway revoke-cf --state "$STATE" --root "$VAULT" --caller remote-reader \
  --receipt "$OPS/cloudflare.json" --token-env "$OPS/cloudflare.env"
```

To retire the gateway, stop its two processes or services, then use the receipt
to remove the DNS record, Access application, and tunnel.

```sh
00system gateway teardown-cf --receipt "$OPS/cloudflare.json" --token-env "$OPS/cloudflare.env"
```
