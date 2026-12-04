# 00system memory

Local Markdown memory vault and MCP server for Codex, Claude Code, Antigravity/T3, and any MCP client.

## Vault layout

```text
<vault-root>/
├── .gitignore                 # Ignores .00system/, *.tmp, *.sqlite*
├── vault.json                 # {"schema":1,"mode":"local"} (or "strict")
├── crew/
│   ├── registrations.json     # Callers, synths, worker flags, optional SHA-256 pins
│   ├── shared.md              # ONE universal rules file loaded by every synth and worker
│   └── <synth>/
│       ├── soul.md            # Synth temperament & values
│       └── voice.md           # Synth style & calibration samples
├── atlas/
│   ├── decisions/             # Reviewed decisions (append-only revisions in atlas/revisions/)
│   └── projects/              # Active project context
├── sources/
│   ├── events/YYYY/MM/        # Sharded paired-turn captures & recall_log notes
│   └── sessions/              # Rolling 10-turn scratchpad per harness
└── .00system/                 # Disposable SQLite FTS5 WAL cache + capture state
```

## Default vault resolution

Every `00system memory` subcommand resolves the vault root in order:

1. `--root <path>`
2. `ZEROSYSTEM_VAULT` environment variable
3. `~/.config/00system/config.json` (saved automatically by `00system init`)

## Core commands

| Command | Purpose |
|---|---|
| `00system init [--root <path>] [--synth <name>] [--owner <name>] [--voice <preset>] [--strict] [--force]` | Initialize vault, templates, `.gitignore`, and default config pointer (refuses cloud-synced paths without `--force`) |
| `00system memory connect <codex\|claude\|antigravity> [--synth <name>] [--capture]` | Register the MCP stdio server, optionally installing local capture hooks for Codex or Claude Code |
| `00system memory disconnect <codex\|claude\|antigravity>` | Surgically remove only 00system MCP & hook entries |
| `00system memory stdio --caller <name>` | Run MCP stdio server (`orient`, `recall_search`, `recall_read`, `recall_log`) |
| `00system memory capture --harness <codex\|claude\|t3> [--caller <name>]` | Paired-turn local capture hook (reads JSON on stdin; file writes with dedicated SQLite locks) |
| `00system memory sweep --harness <gemini\|codex\|antigravity> [--caller <name>] [--source <dir>] [--since <ISO date>] [--dry-run]` | Import finished turns from the session logs a harness already writes to disk (read-only on the logs; safe to rerun) |
| `00system memory approve <draft-id-or-file> [--kind decision] [--rationale "..."] --yes` | Record local CLI approval of a reviewed draft with append-only revision history |
| `00system memory recent [--limit 10] [--harness <name>]` | Inspect recent captured turns immediately |
| `00system memory health` / `reindex` | Verify vault structure, quarantine, and FTS5 index |
| `00system memory pin [--clear]` | Opt in to strict SHA-256 identity pinning (or clear pins for live edits) |
| `00system memory backup --out <dir>` / `restore --from <dir> --root <new> [--allow-unverified]` | Portable directory snapshot with SHA-256 `backup-manifest.json` (excluding `.00system/`) and pre-validated restore |

## Capture, backups, and local approval

- New connections install no capture hooks by default. `--capture` enables them for Codex and Claude Code. Antigravity connection configures MCP only. Reconnecting without `--capture` leaves existing hooks untouched. Disconnect and reconnect to remove previously installed hooks while keeping MCP access.
- Capture saves prompts and assistant replies as readable local files. Connected models can receive those files through Memory recall. You can set `ZEROSYSTEM_CAPTURE_DISABLE=1` in the harness environment to pause capture, or `ZEROSYSTEM_WORKER=1` to skip worker sessions. Credential filtering recognizes a limited set of patterns.
- `memory sweep` needs no hook. It reads the session logs a harness already keeps on disk (Gemini CLI, Codex, Antigravity) and saves each finished turn, one prompt plus the final reply, as the same kind of record capture writes, filed under the month the prompt was typed and marked `source_channel: import`. The logs are opened read-only. `--dry-run` prints the counts without writing, `--since` ignores older turns, and `--source` reads a log directory other than the default.
  - **What is saved.** Only text the person typed and the text of the final answer. Tool calls, tool output, model reasoning, content parts of any other type and instructions the harness injected are dropped, not joined in; injected blocks are removed however deeply they nest. The credential filter runs on the whole joined prompt and the whole reply before they are shortened, and again on the finished record with its session id and every other field, so a match anywhere skips the turn (`possible_credential`). Sub-agent sessions and trivial exchanges are skipped, the same as capture. A dry run applies every one of these checks, the size limit included (`too_large`), and reports the reasons a real run would.
  - **What counts as a final reply.** A turn with no final reply is skipped (`no_final_reply`) however old the log is; narration beside a tool call, commentary and anything still running are never a reply. Codex marks it: the turn must end in `task_complete`, and the reply is the `final_answer` message that completion closes, so a final answer followed by more tool work does not count. Gemini CLI and Antigravity write no such marker, so the sweep takes the last model message of the turn only when it has text, carries no tool call (inline `functionCall` parts included), is not followed by more tool work or an error and, for Antigravity, has status `DONE`. An Antigravity `GENERIC` step that is `DONE` and carries no tool call is bookkeeping and leaves the answer before it standing. The last turn of a log that changed in the past minute is left for the next run (`incomplete`).
  - **Rows that cannot be read.** A malformed row, or one longer than the 16 MiB line limit, makes the turn it fell in undecided. That turn is skipped (`unreadable_row`); the hidden row is never treated as if it were absent.
  - **Rolled-back Codex turns.** A turn the log has already rolled back (`thread_rolled_back`) when the sweep reads it is skipped (`rolled_back`). A turn imported before a later rollback stays in the vault: the vault records what was said, and nothing is taken back.
  - **One turn, one record.** A turn is identified by harness, session and turn id, each in full, and never by its text. The same prompt typed twice is two turns, and two sessions that share a turn id and its words are two turns: both are imported. Nothing is matched across sessions, in either direction. A turn the capture hook already saved in that session is skipped (`already_captured`), in any month directory, and a second sweep writes nothing (`already_imported`). A hook that arrives after the sweep for a turn of its own session writes nothing and returns `already_imported`; the imported record is not rewritten. Sweep and capture take the same per-session lock around this check, and the sweep checks the log's size and modification time again under that lock before it writes (`source_changed`).
  - **A stuck hook record.** A hook record whose reply never arrived is finished from the log: when the log holds the same turn of the same session with a final reply, the sweep completes that record in place (`turns.completed`). It stays a hook record. A Stop that arrives later writes nothing and returns `already_imported`. While the log has no final reply for it, the record is left alone and the log is read again on every run.
  - **Revisions.** When the log's final reply for an imported turn differs from the stored one (an edited answer, or text appended after the import), the sweep writes a second record that names the first in its sources as `revision-of:<id>` (`turns.revised`). The first record is never rewritten. A turn the hook captured in full is not revised.
  - **A Stop that names no turn.** It never updates a record across an import: if the sweep imported a later turn of that session, the Stop writes a record of its own and leaves the earlier hook record alone.
  - **Accepted duplicates.** Losing a turn is worse than keeping two, so these are kept: a hook record that carries no turn id, or a turn id the log does not use (hook turn ids are cut at 256 characters, the log's are not), cannot be tied to the log's turn; the standalone record of a Stop that names no turn; and a hook whose session id differs from the id the log gives the same session. No mapping between the two ids exists, so none is guessed.
  - **Who started an Antigravity conversation.** Conversations a parent conversation spawned are screened out as sub-agents. When the logs sit in a T3 Code data directory, its state database is opened read-only (thread ids only) to find the conversations a thread delegated to another; those are screened out as sub-agents too. A conversation in such a directory that the database does not list, or any conversation there when the database cannot be read, is imported with `origin:unknown` in its sources rather than passed off as started by a person. The result reports the count of each under `origins`.
  - **State.** Sweep state lives in `.00system/sweep-state/`: one cursor per log and one lock per harness. There are no per-turn claim files; each writer finds a turn by reading the session's own records. A cursor is trusted only while the log is unchanged and every record it names still decodes as the record of that turn, so a failed publication (`publish_collision`), a record deleted by hand or a file replaced with something else is imported again on the next run. A log that changes while it is being read is counted under `sessions.changed` and nothing is saved from it until the next run. A turn with an unusable timestamp is skipped on its own (`bad_timestamp`). The state directory can be deleted; the records on disk are what prevent duplicates.
  - **Memory.** Text is read in two passes and held only for the turns being written, but the first pass keeps a small entry for every message of a log. A log of 300,000 short rows (about 30 MB) needs roughly 100 to 130 MiB of heap, well inside the Node default. A much larger log needs a larger `--max-old-space-size`.
- Backups are readable copies of vault files, including captured conversations. The manifest checks integrity. Choose a trusted destination and use a new directory for each snapshot.
- Local approval uses the vault's OS account as its trust boundary. Read the candidate and pass `--yes` to record approval. Any process with equivalent filesystem or shell access can use the local path. Strict mode requires a signed approval path. The optional `ZEROSYSTEM_CONFIG` variable overrides the config file location.

## MCP tools

- **`orient(project?)`** - Loads `crew/shared.md`, then `crew/<synth>/{soul,voice}.md` (skipped for `worker: true` callers), then active `atlas/` context within a 32 KiB cap (`project` → standing docs → `atlas/projects/` → newest `atlas/decisions/`), listing any omitted paths in `omitted_atlas`.
- **`recall_search(query, scope?, kind?, status?, project?, limit?)`** - Reconciles Markdown into WAL-mode SQLite FTS5 inside `BEGIN IMMEDIATE` (skipping unchanged historical `YYYY/MM` directories) and returns version-pinned snippets.
- **`recall_read(id|path, version?, start_line?, end_line?, start_column?, end_column?)`** - Reads exact lines/columns from current or historical revisions.
- **`recall_log(key, kind, title, body, ...)`** - Idempotently writes an attributed record under `sources/events/YYYY/MM/` with server-enforced `source_channel: "mcp_recall_log"` and `trust_tier: "unattested_local"`.

## Provenance and concurrency

- Provenance is split into `source_channel` (`hook_turn`, `mcp_recall_log`, `cli_manual`, `import`), `trust_tier` (`unattested_local`, `owner_cli`, `ed25519_attested`), and optional `attestation`. `recall_log` sets attribution at the MCP boundary.
- `capture`, `sweep`, `recall_log`, and `approve` write canonical files outside the search index. Capture uses dedicated SQLite lock files to coordinate concurrent writers.
- SQLite connections enforce `PRAGMA journal_mode = WAL`, `PRAGMA busy_timeout = 5000`, and `BEGIN IMMEDIATE` for index reconciliation.
