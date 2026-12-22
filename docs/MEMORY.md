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
- Codex skips new or changed hooks until you approve them with `/hooks`, or under Settings > Hooks in its desktop app. On Windows, Codex capture needs `node` on PATH and a vault path without `%`, `$`, backticks or double quotes.
- Capture saves prompts and assistant replies as readable local files. Connected models can receive those files through Memory recall. You can set `ZEROSYSTEM_CAPTURE_DISABLE=1` in the harness environment to pause capture, or `ZEROSYSTEM_WORKER=1` to skip worker sessions. Credential filtering recognizes a limited set of patterns.
- `memory sweep` needs no hook. It reads the session logs a harness already keeps on disk (Gemini CLI, Codex, Antigravity) and saves each finished turn, one prompt plus the final reply, as the same kind of record capture writes, filed under the month the prompt was typed and marked `source_channel: import`. The logs are opened read-only. `--dry-run` prints the counts without writing, `--since` ignores older turns, and `--source` reads a log directory other than the default.
  - **What is saved.** Only text the person typed and the text of the final answer. Tool calls, tool output, model reasoning, content parts of any other type and instructions the harness injected are dropped, not joined in. Injected blocks that are properly nested are removed however deep they go. Tags that are unbalanced or closed in the wrong order lose text and never keep any: an opener left over takes everything after it, and a closer left over takes everything before it. The credential filter reads the whole joined prompt and the whole reply before they are shortened, the seam between two parts of a prompt included, and reads the finished record field by field as decoded values, so escaped whitespace cannot hide a match. A match anywhere skips the turn (`possible_credential`). Sub-agent sessions and trivial exchanges are skipped, the same as capture. A dry run applies every one of these checks, the size limit included (`too_large`), and reports the reasons a real run would.
  - **What counts as a final reply.** A turn with no final reply is skipped (`no_final_reply`) however old the log is; narration beside a tool call, commentary and anything still running are never a reply. For every harness the reply is the last thing the model said with no tool work after it. Codex: the turn must end in `task_complete`, and reasoning, a tool call or a tool result after the last assistant message means the turn has no final reply, even when the completion event repeats that message. `commentary` is never a reply, so commentary said after tool work does not bring back an answer given before it. The completion event's own copy of the last message is used only when it is the same message the log shows last, or when the log holds no assistant message for the turn at all. Gemini CLI and Antigravity write no completion marker, so the sweep takes the last model message of the turn only when it has text, carries no tool call (inline `functionCall` parts included), is not followed by more tool work or an error (a model row that holds only a tool result is tool work) and, for Antigravity, has status `DONE`. An Antigravity `GENERIC` step that is `DONE` and carries no tool call is bookkeeping and leaves the answer before it standing. The last turn of a log that changed in the past minute is left for the next run (`incomplete`). That quiet period is on by default; an error or tool row appended in the instant between the last read and the write is not guarded against further.
  - **Rows that cannot be read.** A malformed row, or one longer than the 16 MiB line limit, makes the turn it fell in undecided. That turn is skipped (`unreadable_row`); the hidden row is never treated as if it were absent. A row that cannot be read while no turn is open counts against the turn that opens next, and does not hold back the turns finished before it.
  - **Rolled-back Codex turns.** Best effort. A turn that a readable rollback row (`thread_rolled_back`) has taken back when the sweep reads the log is skipped (`rolled_back`). A rollback row that cannot be read takes nothing back, and a turn imported before a later rollback stays in the vault, so a turn that was really said and later rolled back can be imported. That is accepted: the vault records what was said.
  - **The sweep only adds.** It creates new import records and never modifies, completes, renames or rewrites a record that already exists, whether the hook or an earlier sweep wrote it. A turn is identified by harness, session and turn id, each in full, and never by its text. The same prompt typed twice is two turns, and two sessions that share a turn id and its words are two turns: both are imported. Nothing is matched across sessions. A turn that a complete hook record (prompt and reply) already covers under the same harness, session and turn id is skipped (`already_captured`), in any month directory. A turn the sweep already imported with the same reply is skipped (`already_imported`), so a second run over unchanged logs writes nothing. Everything else is imported. The sweep takes the hook's per-session lock while it picks a file name, so the two never claim the same file.
  - **Revisions.** When the log's final reply for an imported turn differs from the one imported (an edited answer, or text appended after the import), the sweep writes a second record, a new file, that names the first in its sources as `revision-of:<id>` (`turns.revised`). The two are told apart by a digest of the whole reply, not of the shortened text a record stores, so a change past the cut is still a revision. A turn the hook captured in full is not revised.
  - **Accepted duplicates.** Losing or altering a reply is worse than keeping two records, so these are kept: a turn whose hook record is still in flight, or holds only a prompt or only a reply, is imported as its own record beside it, and the hook record is left as it is; a hook that arrives after the sweep imported its turn does not select or rewrite the import (hook lookups ignore import records) and writes a record of its own; a hook record that carries no turn id, or a turn id the log does not use (hook turn ids are cut at 256 characters, the log's are not), cannot be tied to the log's turn; and a hook whose session id differs from the id the log gives the same session. No mapping between the two ids exists, so none is guessed.
  - **Who started an Antigravity conversation.** Conversations a parent conversation spawned are screened out as sub-agents. When the logs sit in the T3 Code provider layout (`<data>/providers/antigravity/...`, whatever the data directory is called), its state database is read (thread ids only) to find the conversations a thread delegated to another; those are screened out as sub-agents too. A conversation in that layout that the database does not list, or any conversation there when the database is missing, locked, corrupt or of another shape, is imported with `origin:unknown` in its sources and never passed off as started by a person. The mapping and the delegated set come from one statement, so one read transaction. The database is read twice in a run, a dry run included: once before the logs are parsed, and once after every session has been judged and before the first write. A conversation counts as started by a person only when both reads list it and neither shows it delegated; a second read that fails or says otherwise makes it `unknown`. When both reads also confirm one unambiguous T3 thread id for that conversation, `t3-thread-id:<threadId>` is recorded in `sources` (matching hook captures); otherwise no thread id is guessed or written. The database is opened immutable when no journal sits beside it, and plain read-only when a live write-ahead log and its shared-memory file are both already there; the sweep never writes to the database or its write-ahead log, creates no `-wal` or `-shm` file, and in any other state answers `unknown`. Accepted limits: reading beside a live write-ahead log marks a reader slot in the existing `-shm` file, which is how SQLite reads and changes nothing in the database; a writer that holds a lock with nothing written yet is read as the committed state; a delegation committed after the second read is not seen; and if the writer exits between the check for its sidecar files and the open, the open can recreate them empty, in which case the sweep notices the files are not the ones it saw and answers `unknown`. The result reports the count of each under `origins`.
  - **State.** There is no cursor. Every run reads every log in scope again and decides turn by turn from the records on disk; the only state is one lock per harness in `.00system/sweep-state/`, which can be deleted. A record edited or emptied by hand is the person's edit and is left alone, and a record deleted by hand is imported again on the next run. A file whose frontmatter no longer reads stands for no turn: it is left as it is and the turn is imported beside it. A failed publication (`publish_collision`) is retried on the next run. A log that changes while it is being read is counted under `sessions.changed` and nothing is saved from it until the next run. A turn with an unusable timestamp is skipped on its own (`bad_timestamp`).
  - **Memory.** Text is read in two passes and held only for the turns being written, but the first pass keeps a small entry for every message of a log. A log of 300,000 short rows (about 30 MB) needs roughly 100 to 130 MiB of heap, well inside the Node default. A much larger log needs a larger `--max-old-space-size`.
- Backups are readable copies of vault files, including captured conversations. The manifest checks integrity. Choose a trusted destination and use a new directory for each snapshot.
- Recovery manifests have a 10 MiB limit. Large manifests omit optional JSON whitespace. If the file list still exceeds the limit, backup fails and any copied files in the output directory are incomplete as a snapshot. Keep the source vault and the last verified backup.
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
