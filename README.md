# 00system

A local Markdown memory vault, Zero housekeeper, and quarantine lab for AI coding tools.

Your AI apps each forget what you told the others. 00system gives Claude, Codex and Gemini one shared memory, kept as plain files on your computer. It needs no API keys and no administrator rights.

## Install

Pick either way. Both run the same installer.

### Ask your AI app

Paste this into T3 Code, Claude Code or Codex:

```text
Set up 00system on this computer by following the instructions at https://raw.githubusercontent.com/kylnor/00system/main/docs/AI-INSTALL.md
```

It asks you two questions, installs everything, and tells you what to do next.

### Or paste one line

**Windows** (open PowerShell from the Start menu):

```powershell
irm https://raw.githubusercontent.com/kylnor/00system/main/install.ps1 | iex
```

**macOS or Linux** (open a terminal):

```bash
curl -fsSL https://raw.githubusercontent.com/kylnor/00system/main/install.sh | sh
```

Setup asks what to call you and whether to save your conversations. Then it connects the AI apps it finds, checks that each connection answers, and turns on a daily check of your memory files.

### Try it

1. Quit and reopen your AI apps, including T3 Code.
2. If you chose to save conversations and use Codex, type `/hooks` in Codex and approve the 00system hooks. Codex saves nothing until you do.
3. Tell Claude: `Remember that my favorite food is tacos.`
4. Open a new Codex chat and ask: `Check your memory. What is my favorite food?`

### If something stops working

```bash
00system fix
```

It checks everything, repairs what is safe to repair, and explains the rest.

### What it does to your computer

- Your memory lives in `00system-vault` in your home folder. Keep it out of OneDrive, iCloud and other synced folders, because syncing can damage a live search index.
- If you save conversations, they are readable text files. Anyone who can open your files can read them, and an AI app sees the parts it looks up.
- If Node.js is missing or too old, the installer downloads a private copy from nodejs.org and checks it against the published SHA-256. Any other Node.js you have is left alone.
- On Windows, the daily check uses Task Scheduler, runs only while you are signed in, and may flash a window for a moment.

### More control

The CLI runs on Linux, macOS, and Windows 10 or 11. On Windows, the quarantine lab, the remote gateway and `zero connect ssh --mode prompt` need WSL 2. To install it yourself, use Node.js 22.16 or newer in the 22.x line, or Node.js 24 or newer. Official Node 23 builds lack the search feature it needs.

```bash
npm install -g 00system
00system setup                # the two-question setup
00system setup --advanced     # choose the folder, voice, backups, connections and schedule
```

Backups copy the vault as readable files, including any captured conversations. Choosing a cloud folder shares that copy with your sync provider.

For scripted setup, answer the questions with flags, or create a vault and connect nothing:

```bash
00system setup --name "Alex" --no-capture --json
00system init [--root ~/00system-vault] [--synth assistant] [--owner alex] [--voice amalgam]
```

`init` creates the vault (default `~/.00system/memory`), writes `.gitignore` so derived SQLite caches stay out of Git, scaffolds `crew/shared.md` plus starter `soul.md`/`voice.md` (and `crew/zero/`), and saves your default vault path in `~/.config/00system/config.json`.

### Check the installation

This guide describes the 0.4 line. Run `00system --version` and `00system --help` to see what your installation supports. The two-question setup, `setup --advanced` and `fix` need 0.4.0 or newer. To try this checkout before publication, use `npm ci` and `node index.js --help`.

```bash
00system status
00system status --json
00system status --backup /path/to/portable-snapshot
```

Status reconciles the local search index and reads the last rounds report. It never accepts a baseline. A configured client still needs a live connection check, and capture is a separate opt-in. The gateway is not contacted. A missing report alone cannot certify that rounds ran. A baseline older than 36 hours warrants another check.

Pass a separate snapshot from `memory backup` to check its manifest and compare reviewed records and identities against the current vault. The audit does not measure the age or completeness of an external backup service. Without this option backup status is unknown. Newer conversations are outside the Atlas and crew comparison. Some older backups omit empty directories. If the audit reports a missing directory, rehearse restore into a fresh directory and create a new snapshot. Exit 0 means local checks completed without findings, 2 means action is needed or setup is missing, and 1 means the check failed.

Before upgrading, save a snapshot outside the vault and restore it into a new directory. Check `memory health --root <restored-path>` and run a known query through a connected client. Record the installed version and retain the previous package so you can switch back without replacing the live vault.

### Optional voice catalog

```bash
# Browse all 23 optional communication registers (keeping plain voice.md or writing your own is always supported)
00system voices list --text
00system voices show systems-concierge --text
00system voices apply systems-concierge [--synth assistant] [--force]
```

### Connect your AI tools

```bash
# Connect Memory and restart the selected harness to load it
00system memory connect codex
00system memory connect claude
00system memory connect antigravity

# Opt in to saving prompts and replies locally (Codex or Claude Code)
00system memory connect codex --capture
00system memory recent
00system memory health

# Or import turns from the session logs a harness already keeps (no hook needed).
# A sweep only adds records and is safe to rerun; a turn a hook left unfinished can end up saved twice.
00system memory sweep --harness gemini --dry-run
00system memory sweep --harness gemini

# Remove 00system's MCP configuration and hooks
00system memory disconnect codex
```

### Connect ChatGPT or Claude over HTTPS

On Linux, use `00system gateway run-sandboxed --live` to expose `orient`, `recall_search`, and `recall_read` through Cloudflare Tunnel and Access Managed OAuth. The gateway mounts the vault's canonical files read-only and maintains its search index separately. The [gateway guide](governance/remote-gateway.md) covers isolated probes, caller registration, systemd user units, and revocation.

### Inspect untrusted repos, packages, and archives in the Lab

```bash
# Two-stage disposable offline container (falls back to read-only static scan if Docker/Podman is absent)
# Exit codes: 0 CLEAN, 1 error, 2 HIGH_RISK, 3 CAUTION, 4 INCOMPLETE
00system lab inspect https://github.com/someone/sketchy-repo
00system lab inspect ./downloaded.zip
00system lab inspect ./local-folder --json

# Open a verified offline shell bound to a trusted CLEAN report's receipt (re-fetches Git once, cannot combine with --net)
00system lab shell https://github.com/someone/sketchy-repo --expect labv1:sha256:...

# Or drop into an unverified offline throwaway container shell for explicit investigation (exit destroys everything)
00system lab shell https://github.com/someone/sketchy-repo
```

A receipt (`labv1:sha256:...`) identifies staged content only — not a verdict by itself — and is emitted only when the canonical tree snapshot completes (targets exceeding canonical tree limits still report all findings with exit `2` or `4`, emit `null` identity/receipt, and cannot pass verified `lab shell --expect`), so pair `--expect <receipt>` with a trusted `inspect` report you reviewed. Verified handoff still stages once (re-fetching a Git URL once into a fresh volume), runs an offline read-only scan, and opens the offline shell on that exact same volume only when a valid identity and receipt match and the fresh scan is complete `CLEAN`. Remote Git URL inspection and `lab shell` require Docker or Podman; install or start a container runtime instead of cloning untrusted repositories manually outside the Lab.

### Daily rounds and Zero (household manager)

```bash
# Run a zero-token drift check across atlas/, sources/, and crew/ (exit 0 clean, 2 drift)
00system zero rounds

# Check vault health, rounds, Zero setup, and connected harnesses
00system zero doctor

# Get a Zero handoff for a fresh thread with terminal access
00system zero --text
00system zero orient

# Install the daily OS timer for zero-token rounds (systemd / launchd / Task Scheduler)
00system zero schedule on --time 08:00
```

### Build a deterministic codebase map (`00system map`)

```bash
# Scan a git repo with zero LLM calls and write .00system/map/{GROUND_TRUTH.md,graph.json}
00system map build [repoPath] [--out <dir>] [--vault <path> --project <slug>]

# Instant local queries against graph.json
00system map callers <file-or-symbol>
00system map blast <file> [--depth 1-3]
00system map table <name>
00system map status [repoPath]
```

`00system map` extracts TypeScript/JavaScript imports & exports, Next.js App Router pages & `/api/*` routes, Cloudflare Workers (`wrangler.toml`), Python imports/entrypoints, SQL migrations/RLS policies, and referenced environment variable names (never reading `.env` values). Every edge is tagged `EXTRACTED` with `file:line`, and outputs are stamped with the exact `git rev-parse HEAD` SHA.

## Coding rules for AI agents

If you run AI agents that write code or open pull requests, [templates/coding.md](templates/coding.md) is a set of rules you can copy into the instructions file they read, such as `AGENTS.md` or `CLAUDE.md` in the repository. It covers isolated branches, independent review before merge, and a hard stop on review and fix loops (8 rounds; change the number to suit).

00system does not install, apply, or enforce these rules. Skip this if you do not write code.

## Mission Control for parallel threads

If you run several AI coding threads at once, [templates/mission-control.md](templates/mission-control.md) is a starter prompt for a pinned Chief of Staff thread. Ping it on demand (or on a light schedule) to sweep active threads, unstick hung runs, settle finished work, and report back in three buckets: **Needs you**, **Ready to ship / settle**, and **Stuck**. It includes a deterministic auto-rollover (baton-pass) protocol backed by `00system` memory, designed to carry state into a fresh thread before context rot builds up. It works with any single model subscription you already have, with an optional note for multi-provider setups.

00system does not install, apply, or enforce this workflow. Skip this if you work in one thread at a time.

## Fleet management skill for Zero

If you run `00system` and T3 Code across multiple Linux servers and Macs over Tailscale and SSH, [skills/zero-fleet-management/SKILL.md](skills/zero-fleet-management/SKILL.md) is an optional skill you can load into Zero. It covers read-only fleet discovery and health audits, opt-in systemd hardening and headless `t3 serve` + `tailscale serve` pairing, a config-driven CI-aware load balancer (`fleet-pick.py`), and a read-only-first nightly maintenance planner (`fleet-maint.py`, with separately authorized Debian/Ubuntu upgrade and staggered reboot plans plus read-only macOS update watch).

00system does not auto-install this skill or modify remote hosts without your confirmation. Skip this if you work on a single machine.

## Command guide

1. **[`00system memory`](docs/MEMORY.md)** - Human-readable Markdown files (`crew/shared.md`, `crew/<synth>/{soul,voice}.md`, `atlas/`, `sources/events/YYYY/MM/`), disposable WAL-mode SQLite FTS5 index, paired-turn local capture, session-log import (`sweep`), append-only reviewed decisions (`approve`), and verified `backup`/`restore`.
2. **[`00system zero`](docs/ZERO.md)** - Built-in household manager persona (`crew/zero/{soul,voice}.md`), zero-token daily `rounds` drift checks, `doctor` diagnostics, clean-window handoff prompts, and OS scheduling.
3. **[`00system lab`](docs/LAB.md)** - Disposable offline quarantine room that catches supply-chain RCE hooks (`.yarnrc.yml`, `.npmrc`, `package.json`, `.cargo/config.toml`, `.devcontainer`), bundled `.git/config` traps, AI-agent instruction/MCP traps (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.gemini/settings.json`, `.mcp.json`), and invisible Unicode steganography.

4. **`00system map`** builds and queries a local graph from a Git repository. Use `00system map --help` for the supported formats and limits.

## Running tests

```bash
npm test
```

## License

MIT
