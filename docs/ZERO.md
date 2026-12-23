# 00system zero

Zero is the built-in household manager for Double Zero System (`00system`).

His job is the house itself: onboarding, diagnostics (`doctor`), daily zero-token drift checks (`rounds`), synth creation, template edits, and vault maintenance. He does not do day-to-day project work, and he does not roleplay inside active coding or browsing threads.

## Identity and Contract

Zero's default persona ships in [templates/zero-soul.md](../templates/zero-soul.md) and [templates/zero-voice.md](../templates/zero-voice.md), and is scaffolded into `crew/zero/` on `00system init` (or added to an existing vault with `00system zero init`).

Core operating rules:

- **Separate rooms:** Zero runs in his own clean thread or window. Working threads carry a short pointer in `crew/shared.md` that hands off to Zero rather than letting a working synth put on Zero's hat. This prevents persona bleed and prevents a session that read untrusted outside text from triggering house changes.
- **Push back with the why:** When a request is fragile, redundant, or wasteful, Zero states the objection and the reason before touching anything.
- **Guard usage:** Before any change that would rewrite many existing files (such as backfilling old records after a template tweak), Zero counts the affected files, states the token cost plainly, and recommends applying the change forward-only.
- **Backup before obedience:** The owner holds final authority. When the owner overrides Zero's objection on a broad or hard-to-unwind change, Zero takes a snapshot via `00system memory backup --out <dir>` first, cites the rollback path, and executes cleanly.
- **Never silently bless drift:** `rounds` and `doctor` never auto-re-pin identity files (`crew/<synth>/{soul,voice}.md`, `crew/shared.md`) and never auto-approve hand edits to reviewed records in `atlas/`.

## Commands

| Command | Purpose | LLM Tokens |
|---|---|---|
| `00system setup` (or bare `00system` before a vault exists) | Two-question setup: asks for a name and whether to save conversations, connects the AI apps it finds, checks that each connection answers, and turns on daily rounds | 0, or 1 if a connection failed |
| `00system setup --advanced` | Zero-guided wizard for the vault path, names, voice, backups, connections, capture and schedule | 0, or 1 on partial failure |
| `00system fix [--root <path>] [--json]` | Rebuilds the search index, restores missing Zero files, repairs broken connections to this vault, and explains anything else. Never accepts drift | 0, or 1 if something needs attention |
| `00system zero [--root <path>] [request...] [--text]` | Print a clean-window handoff prompt (and any pending rounds summary) | 0 |
| `00system zero init [--root <path>] [--force]` | Add `crew/zero/{soul,voice}.md` and register the `zero` caller in an existing vault | 0 |
| `00system zero rounds [--root <path>] [--accept-baseline] [--notify] [--backup <dir>] [--max-backup-age <days>] [--quiet]` | Deterministic drift check across `atlas/`, `sources/`, and `crew/` | 0 |
| `00system zero doctor [--root <path>] [--fix-safe] [--backup <dir>]` | Combined check of vault health, rounds, Zero setup, and connected harnesses (`--fix-safe` rebuilds only disposable SQLite FTS5) | 0 |
| `00system zero schedule <on\|off\|status> [--root <path>] [--time 08:00] [--notify] [--dry-run]` | Manage the daily OS timer (`systemd --user` on Linux, `launchd` on macOS, Task Scheduler on Windows) | 0 |
| `00system zero connect local [--root <path>] [--harnesses <list>] [--caller <name>] [--capture] [--dry-run]` | Wire and verify local CLI harnesses (`claude`, `codex`, `antigravity`) | 0 |
| `00system zero connect ssh <user@host> --remote-root <path> [--mode always\|prompt] [--identity <path>] [--dry-run]` | Verify live SSH MCP handshake and wire another machine (always-on or interactive *"connect or keep separate?"* prompt) | 0 |
| `00system zero connect web <claude\|chatgpt\|gemini> [--host <domain>] [--redirect-uri <https-uri>] [--receipt <path>] [--token-env <path>] [--dry-run]` | Verify remote gateway and wire Claude.ai, ChatGPT, or Gemini Web (adds Gemini's redirect URI to Cloudflare Access and registers a `client_secret_post` OAuth client) | 0 |
| `00system voices list [--group <group>] [--text]` | List the 23 optional communication-register voice templates (alias: `00system zero voices list`) | 0 |
| `00system voices show <id> [--text]` | Read an optional voice template before applying it | 0 |
| `00system voices apply <id> [--root <path>] [--synth <name>] [--force]` | Apply an optional voice template to `crew/<synth>/voice.md` (refuses to overwrite custom voices or `crew/zero/voice.md` without `--force`) | 0 |

## Guided First-Time Setup and Cloud Storage Guidance

Running `00system setup --advanced` starts Zero's guided onboarding flow:

- Detects installed tools (T3 Code, Claude Code, Codex, Antigravity/Gemini, Docker) and recommends **T3 Code** as an optional desktop hub that keeps working threads separate from Zero's maintenance window.
- Keeps the live vault on local disk (default `~/00system-vault`) and actively warns against placing a live vault inside iCloud Drive, Google Drive, Dropbox, or OneDrive (where SQLite WAL, atomic lockfiles, and `.icloud` eviction stubs cause corruption or false drift), and offers a separate backup choice. It skips backups by default. A snapshot copies readable vault files, including captured conversations, to the destination you choose.
- Lets the owner keep the clean default `voice.md`, browse and apply any of the 23 optional voice templates, connect detected harnesses, enable daily morning rounds, and receive a ready-to-paste handoff prompt to meet Zero.

## Optional Voice Catalog

Voice presets live in [templates/voices/](../templates/voices/catalog.json) and are strictly optional. Every synth works cleanly with the starter `voice.md` or a custom hand-written file. Presets supply communication register, structure, and habits only, while keeping the synth's identity, rules, and trust boundaries anchored in `soul.md` and `shared.md`. You can also pass `--voice <id>` directly to `00system init` or `00system memory connect`. For the two-question setup without prompts, pass `--name` with `--capture` or `--no-capture`. For scripted setup that connects and schedules only what you list, pass `--yes` for the default local setup, `--connect` to select harnesses, `--capture` to add supported hooks, and `--backup` with a destination to make a snapshot.

## Daily Rounds (Zero-Token Drift Detection)

`00system zero rounds` is a pure local Node.js check designed to run once a day via the OS scheduler without calling any model.

### What rounds checks

Rounds maintains a derived baseline at `.00system/rounds-baseline.json` (gitignored and excluded from backups) and compares current disk state against that baseline, `crew/registrations.json`, and vault verification rules:

1. **Outside edits (`outside_edit`):** A finalized file in `sources/events/` or a file in `atlas/` changed bytes outside normal engine writes.
2. **Reviewed-record drift (`reviewed_drift`):** A reviewed record in `atlas/` was hand-edited so its content no longer matches its `approval.revision` digest or revision chain.
3. **Outside deletions (`deleted`):** A file present in the last accepted baseline is missing on disk.
4. **Crew changes and pin drift (`pin_drift`, `crew_changed`, `crew_added`, `identity_missing`):** Identity or registration files under `crew/` drifted from SHA-256 pins in `registrations.json`, changed outside baseline, went missing, or appeared unexpectedly.
5. **Quarantined or stray files (`quarantined`, `untracked_file`, `oversized_file`):** Malformed frontmatter, scope mismatches, duplicate IDs, oversized files, or non-record files dropped into `atlas/` or `sources/`.
6. **House hygiene (`layout_issue`, `permission_warning`, `stale_backup`):** Missing canonical directories, group-writable files in local mode, or backups older than `--max-backup-age` days (default: 7).

Normal engine activity does not trigger false drift:

- Valid new captures written to `sources/events/YYYY/MM/` and paired-turn `in_flight` to `complete` finalization are accepted automatically.
- Valid newly approved records and append-only revision chains in `atlas/` are accepted automatically.
- Rolling scratchpads in `sources/sessions/` are skipped.

### Exit codes

- `0`: House is clean. `.00system/rounds-baseline.json` is updated and any prior `.00system/rounds-report.json` is cleared.
- `2`: Drift detected. `.00system/rounds-report.json` is written and the prior baseline is preserved so drift is not forgotten on the next run.
- `1`: Vault error, symlink violation, or unsafe path/permission failure.

### How drift reaches the owner at zero background cost

1. **Default (0 background LLM tokens):** When `.00system/rounds-report.json` exists with `state: "drift"`, `orient()` attaches a single compact `housekeeping_notice` field (under 360 bytes, omitted if identity files leave no budget headroom, with paths outside the caller's scopes redacted) pointing the owner to open Zero in a clean window. When the house is clean, the report file does not exist and `orient()` emits zero extra bytes.
2. **Optional desktop ping (0 LLM tokens):** Pass `--notify` to `00system zero rounds` (or `00system zero schedule on --notify`) to send a native desktop notification (`notify-send` on Linux, `osascript` on macOS, a tray notification on Windows) only when exit code `2` occurs.
3. **Resolving drift:** Open Zero in a clean window (`00system zero --text`). Zero reads `.00system/rounds-report.json` (which caps stored findings at 250 while preserving exact `count`) directly instead of scanning the vault. For each item, the owner chooses to either restore from backup, re-approve (`00system memory approve … --yes`), re-pin (`00system memory pin`), or acknowledge intentional local changes (`00system zero rounds --accept-baseline`).

`--accept-baseline` clears baseline-diff findings (`deleted`, `outside_edit`, `crew_changed`, `crew_added`, `baseline_corrupt`) after owner review, but refuses to silence active integrity blockers (`pin_drift`, `reviewed_drift`, `quarantined`, `untracked_file`, `oversized_file`, `identity_missing`, `identity_issue`, `layout_issue`).

When `00system zero schedule on` writes the OS unit/plist files but `systemctl --user` or `launchctl bootstrap` cannot activate them (for example in a headless session without a user daemon), it reports `state: "files_written_only"` with `scheduler_error` and exits non-zero rather than claiming the timer is active.

Windows keeps one rounds task per user. If it belongs to another vault, `on` refuses and names that vault, `off` leaves the task alone, and `status` reports `unscheduled` with the other vault as `configured_root`.

## Clean-Window Handoff

Run `00system zero --text` to get a handoff prompt and paste it into a fresh assistant thread with terminal access. The prompt runs `00system zero orient`, which loads the registered Zero identity and vault context. The ordinary Memory server keeps the caller it was started with.

To use Zero in an MCP-only client, run `00system zero` and use the returned `mcp_command` to configure a separate stdio server. That server starts with the Zero caller.

## Optional Skills

- **Fleet Management ([skills/zero-fleet-management/SKILL.md](../skills/zero-fleet-management/SKILL.md)):** Optional skill for multi-machine Linux and macOS fleets running `00system`, T3 Code Linked Environments, and Tailscale/SSH. Covers read-only discovery and health audits, opt-in host hardening (`t3code.service` concurrency guardrails, `docker.service` Tailscale boot order, headless `t3 serve` + `tailscale serve` HTTPS pairing), config-driven CI-aware load balancing (`scripts/fleet-pick.py`), and a read-only-first nightly maintenance planner (`scripts/fleet-maint.py`, emitting separately authorized Debian/Ubuntu upgrade and staggered reboot plans, unsupported-distro reporting, NVIDIA error classification, and read-only macOS watch). Nothing is installed or modified on any host without owner confirmation.
