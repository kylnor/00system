# 00system

A local Markdown memory vault, Zero housekeeper, and quarantine lab for AI coding tools.

The CLI targets Linux and macOS. The Memory vault engine also supports Windows. Capture hooks use POSIX shell syntax. Requires Node.js `>= 22.13.0` (built-in SQLite FTS5) and zero LLM API keys.

## Quick start

```bash
npm install -g 00system   # or from a local checkout: npm install -g .
00system
```

Run `00system` in an interactive terminal to set up the vault. Zero offers optional voice presets, harness connections, transcript capture, coding guardrails, and daily drift checks. Setup skips connections, transcript capture, coding guardrails, and backups unless you choose them.

Backups copy the vault as readable files, including any captured conversations. Choosing a cloud folder shares that copy with your sync provider.

For non-interactive / scripted setup:

```bash
00system init [--root ~/00system-vault] [--synth assistant] [--owner alex] [--voice amalgam]
```

This creates your local Markdown vault (default `~/.00system/memory`), writes `.gitignore` so derived SQLite caches stay out of Git, scaffolds `crew/shared.md` plus starter `soul.md`/`voice.md` (and `crew/zero/`), and saves your default vault path in `~/.config/00system/config.json`.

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

# Remove 00system's MCP configuration and hooks
00system memory disconnect codex
```

### Coding guardrails (opt-in)

For people who run AI agents that write code or open pull requests. Everyone else can skip it: setup asks, and the default is No.

```bash
00system setup --coding [--max-review-rounds 8]   # or answer yes in the wizard; --no-coding turns it off
00system coding enable [--max-review-rounds 8]    # cap is a whole number from 1 to 20
00system coding status
00system coding disable

00system guard record owner/repo@branch [--kind review|push]   # count one round
00system guard check owner/repo@branch                         # read only
00system guard status                                          # tracked refs and tripped breakers
00system guard reset owner/repo@branch                         # for a human, not an agent
```

**These guardrails are rules-only (prompt-governed) on every tool, including Claude Code, Codex, and Antigravity.** No hooks are installed and nothing intercepts a push or a review. They work when your agents follow them.

Enabling adds two things:

- **Rules:** `crew/coding.md` plus one marked block in `crew/shared.md`: isolated branches, independent review before merge, checkpoints at rounds 3 and 4, a hard stop at the cap (default 8), and an instruction to record each round with the guard. Text outside the block is never touched, and a `coding.md` you have edited is never rewritten with new rules. On a pinned or strict vault, run the `next_steps` the command prints (usually `00system memory pin`).
- **Circuit breaker:** `00system guard` counts rounds per pull request or branch, and only when `00system guard record` runs. A ref's round count is the larger of its reviews and its pushes. A request past the cap exits `2` with instructions to stop, stop watching, and report, plus the reset command for the human. Morning rounds flags every ref at or past the cap.

The cap is stored in the vault next to the counters, so another 00system config pointed at the same vault keeps it. `coding enable` and `coding disable` refuse a 00system config file that is a symbolic link or not a regular file, and a `setup` that turns guardrails on or off refuses a linked one.

The breaker is a speed bump for a looping agent, not a security boundary: an agent that never calls `guard`, or that ignores a non-zero exit, is not stopped.

`coding disable` removes the marked block and an unedited `coding.md`. An edited `coding.md` stays, with a note on top saying its rules are off. A file too large to take the note is left as it was. Round counters stay.

The guard tracks up to 500 refs in a counter file of at most 320 KB. To make room it drops only counters that are below the cap and untouched for 30 days. When none qualifies it refuses to count until a human resets finished refs.

### Inspect untrusted repos, packages, and archives in the Lab

```bash
# Two-stage disposable offline container (falls back to read-only static scan if Docker/Podman is absent)
00system lab inspect https://github.com/someone/sketchy-repo
00system lab inspect ./downloaded.zip
00system lab inspect ./local-folder --json

# Drop into an offline throwaway container shell (exit destroys everything)
00system lab shell https://github.com/someone/sketchy-repo
```

### Daily rounds and Zero (household manager)

```bash
# Run a zero-token drift check across atlas/, sources/, and crew/ (exit 0 clean, 2 drift)
00system zero rounds

# Check vault health, rounds, Zero setup, and connected harnesses
00system zero doctor

# Get a Zero handoff for a fresh thread with terminal access
00system zero --text
00system zero orient

# Install the daily OS timer for zero-token rounds (systemd / launchd)
00system zero schedule on --time 08:00
```

## Three tools, one small repo

1. **[`00system memory`](docs/MEMORY.md)** - Human-readable Markdown files (`crew/shared.md`, `crew/<synth>/{soul,voice}.md`, `atlas/`, `sources/events/YYYY/MM/`), disposable WAL-mode SQLite FTS5 index, paired-turn local capture, append-only reviewed decisions (`approve`), and verified `backup`/`restore`.
2. **[`00system zero`](docs/ZERO.md)** - Built-in household manager persona (`crew/zero/{soul,voice}.md`), zero-token daily `rounds` drift checks, `doctor` diagnostics, clean-window handoff prompts, and OS scheduling.
3. **[`00system lab`](docs/LAB.md)** - Disposable offline quarantine room that catches supply-chain RCE hooks (`.yarnrc.yml`, `.npmrc`, `package.json`, `.cargo/config.toml`, `.devcontainer`), bundled `.git/config` traps, AI-agent instruction/MCP traps (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.gemini/settings.json`, `.mcp.json`), and invisible Unicode steganography.

## Running tests

```bash
npm test
```

## License

MIT
