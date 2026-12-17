# 00system lab

Disposable quarantine inspection room for untrusted Git repositories, packages, local directories, and archives. 100% deterministic with zero LLM API keys required.

## Honest scope

- **What it protects against:** Malicious code execution during clone/extract/inspect (`package.json` lifecycle scripts, `.yarnrc.yml` `yarnPath`, `.npmrc`, `.cargo/config.toml`, `setup.py`, `pyproject.toml` custom PEP 517 backends/`backend-path`/Poetry/Hatch hooks, `.devcontainer` `initializeCommand`, `.vscode/tasks.json`, `.vscode/settings.json` executable overrides, `.envrc`, bundled `.git/config` and hooks, zip-slip, archive bombs, duplicate/colliding archive members), credential harvesting and `curl`/`wget` upload/POST exfil sinks, AI-agent traps (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.gemini/settings.json`, `.mcp.json`), invisible Unicode steganography (zero-width, bidi overrides, Tag block, Variation Selectors, Hangul Fillers), and source drift between inspection and verified offline shell use.
- **What `CLEAN` means:** `CLEAN` means static coverage was complete (`coverage_complete: true`) with zero high or medium findings, making the snapshot eligible for **verified offline Lab use** (`00system lab shell <target> --expect <receipt>`). It does **not** authorize host execution, export to your host workspace, or proof against Linux kernel container-escape zero-days or novel logic flaws. Always review findings with your own eyes before trusting downloaded code.

Use an unauthenticated clone URL without a query string or fragment. Remote clone and `lab shell` require a container runtime. Local archive fallback requires Python 3. The Lab checks a fixed list of obvious credential paths. It cannot identify every secret, so inspect only inputs you are willing to stage.

## Commands

```bash
# Check Docker/Podman availability
00system lab check

# Inspect a Git URL, local directory, or .zip/.tar archive
00system lab inspect https://github.com/someone/repo
00system lab inspect ./archive.zip
00system lab inspect ./local-dir --json
00system lab inspect ./local-dir --no-container

# Open a verified offline shell bound to a fresh complete CLEAN receipt (no --net)
00system lab shell https://github.com/someone/repo --expect labv1:sha256:...

# Open an unverified disposable shell for explicit investigation (labeled [UNVERIFIED])
00system lab shell https://github.com/someone/repo
00system lab shell ./local-dir --net   # unverified, network enabled (still zero host mounts)
```

## Exit codes and verdict precedence

By default, `00system lab inspect` uses distinct nonzero exit codes so scripts and automation fail closed:

| Exit code | Meaning |
| --- | --- |
| `0` | `CLEAN` (`coverage_complete: true`, zero high/medium findings; eligible for verified offline Lab use) |
| `1` | Operational error, malformed CLI/input, staging refusal, or receipt mismatch |
| `2` | `HIGH_RISK` (wins over coverage gaps and medium findings) |
| `3` | `CAUTION` (`coverage_complete: true`, medium findings present) |
| `4` | `INCOMPLETE` (coverage gaps or scan limits hit; wins over medium findings) |

Verdict precedence is strictly `HIGH_RISK` > `INCOMPLETE` > `CAUTION` > `CLEAN`, while `coverage_complete` is always reported independently in both terminal output and `--json`.

### Scripted inspect + verified offline shell example (handling nonzero exits)

```bash
# Capture JSON output and handle nonzero inspect exit codes explicitly
report=$(00system lab inspect https://github.com/someone/repo --json)
status=$?

case "$status" in
  0)
    receipt=$(printf '%s\n' "$report" | jq -r '.receipt')
    # Stage once, re-scan read-only/offline on the exact staged volume, verify receipt + CLEAN
    00system lab shell https://github.com/someone/repo --expect "$receipt"
    ;;
  2)
    echo "Blocked: HIGH_RISK findings detected (exit 2)" >&2
    exit 2
    ;;
  3)
    echo "Review needed: CAUTION medium findings detected (exit 3)" >&2
    exit 3
    ;;
  4)
    echo "Blocked: INCOMPLETE static coverage (gaps or scan limit, exit 4)" >&2
    exit 4
    ;;
  *)
    echo "Error: Lab inspection failed (exit $status)" >&2
    exit 1
    ;;
esac
```

## Content identity and versioned receipts

Every complete snapshot reports a deterministic canonical content identity (`tree-v1`, SHA-256 over byte-sorted unambiguous relative paths, entry types, empty directories, normalized executable bits, file lengths, and file digests) plus a usable versioned receipt (`labv1:sha256:<64-hex>`) bound to the source kind, canonical tree, relevant source identifiers, and Lab policy version (`lab-policy-v1`):

- **Directories:** Hashes the full admitted payload (including any supplied `.git/` directory) while refusing symlinks, special files, and credential paths. In `--no-container` mode, Lab copies a bounded private snapshot first so hashing and scanning inspect identical immutable bytes.
- **Archives (`.zip`, `.tar`, `.tar.gz`, etc.):** Hashes the exact immutable input archive bytes (`archive_sha256`, `archive_bytes`, `archive_format`) inside `extract.py` as well as the unpacked canonical tree (`tree_sha256`), preserving normalized executable bits (`0755`/`0644`) while stripping setuid/setgid/sticky and group/other write permissions. Repacking identical files into a different archive changes `archive_sha256` and the receipt.
- **Git URLs:** Captures the full `git_commit` (`HEAD`) and `git_tree` (`HEAD^{tree}`) inside the hardened Stage 1 clone, removes clone-generated root `.git` metadata before inspection and verified shell use so real Git clones are repeatable, and binds `git_commit`, `git_tree`, and `tree_sha256` in the receipt.

## How container isolation and verified shell work

When Docker or Podman is available, `00system lab` uses a **two-stage ephemeral named volume** (`00lab-<pid>-<uuid>`) with tracked container IDs, hard timeouts, signal handlers (`SIGINT`/`SIGTERM`), forced container removal on error/timeout, and verified volume removal (`volume inspect` check):

1. **Stage 1 (Staging):**
   - Remote Git URLs clone with hardened git flags (`protocol.ext.allow=never`, `protocol.file.allow=never`, `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.symlinks=false`, `--no-recurse-submodules`) into the ephemeral volume, capture `HEAD` commit & tree SHAs, and strip clone-generated root `.git` for `inspect` and verified `shell --expect`.
   - Local paths refuse home/system roots and exact secret target names (`.ssh`, `.aws`, `.gnupg`, `.env`, `.envrc`, `.netrc`, `.docker`, `.kube`, `credentials`, `gcloud`, `.git-credentials`), and stream-walk the entire tree admitted to staging (failing closed past 20,000 entries, 5,000 dirs, or depth 32) to refuse nested credential files/directories or credential symlinks. Staging runs offline (`--network none`) over `stdin` with zero host bind mounts and unpacks archives via `extract.py` (immutable private input snapshot, bounded-decompression streaming tar with per-member PAX/GNU header byte caps, full ZIP/ZIP64 input and central-directory size preflight bound to the parser's exact end record, rejecting path traversal, duplicate/colliding entries, symlinks/hardlinks, device nodes, >20,000 entries, >5,000 directories, depth >32, and >512 MiB unpacked bytes).
2. **Stage 2 (Inspection / Verification):**
   - `inspect` runs offline (`--network none`), `--read-only` rootfs, `--tmpfs /tmp:rw,noexec,nosuid,size=64m`, `--cap-drop ALL`, `--security-opt no-new-privileges`, non-root user (`65534:65534` on Docker, `--userns=keep-id` on Podman), with the volume mounted `:ro`.
   - `shell <target> --expect <receipt>` requires a strict valid receipt (`labv1:sha256:<64-hex>`) and forbids `--net`. It stages **once**, runs the same read-only/offline Stage 2 scan on that exact staged volume, checks the fresh receipt against `--expect` in constant time, and requires a fresh isolated complete `CLEAN` report before opening the offline shell on **that exact same volume**. Any drift (changed bytes, executable bit, archive bytes, or Git commit/tree), coverage gap, `CAUTION`/`HIGH_RISK` finding, timeout, or runtime/cleanup error fails closed without starting the shell and destroys the ephemeral volume.
   - Normal `shell <target>` (without `--expect`) remains available for explicit investigations, is clearly labeled `[UNVERIFIED]`, runs offline by default (`--network none`, optional `--net`), and verifies volume removal on exit or signal.

If Docker/Podman is not installed, `00system lab inspect` on local directories and archives falls back cleanly to strict read-only static scanning over a bounded private snapshot (applying the same quotas and `extract.py` guards) with a clear banner noting container isolation is inactive.

## Safe for terminals and AI assistants (`--json`)

- **Verdict accuracy:** `verdict`, `coverage_complete`, and `counts` are computed from ALL unique detections and coverage gaps (`limit_hit`, oversized/binary/media/minified/nested-archive/symlink/special-file gaps) before capping displayed findings at 500, and high-severity findings are prioritized so info noise cannot hide them.
- **Terminal display:** All rendered paths and targets escape ASCII/C1 control characters (including ANSI escapes) and invisible/bidi Unicode into `\uXXXX` notation. Tool/extractor errors map to fixed scanner-authored diagnostics rather than echoing raw untrusted stderr.
- **`--json` output (`schema: 3`):** Emits `schema`, `policy_version`, `verdict`, independent `coverage_complete`, `source_type`, legacy path identifiers (`target_sha256`, per-item `file_sha256`), opaque `content_identity`, versioned `receipt`, opaque path references (`file_ref`, safe `ext`), `severity`, `category`, `indicator`, `line`, scanner-authored `detail`, full `counts`, truncation counters, and `coverage_gaps` — never raw untrusted filenames, target strings, or README/comment prose.
