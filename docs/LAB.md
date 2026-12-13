# 00system lab

Disposable quarantine inspection room for untrusted Git repositories, packages, local directories, and archives. 100% deterministic with zero LLM API keys required.

## Honest scope

- **What it protects against:** Malicious code execution during clone/extract/inspect (`package.json` lifecycle scripts, `.yarnrc.yml` `yarnPath`, `.npmrc`, `.cargo/config.toml`, `setup.py`, `pyproject.toml` custom PEP 517 backends/`backend-path`/Poetry/Hatch hooks, `.devcontainer` `initializeCommand`, `.vscode/tasks.json`, `.vscode/settings.json` executable overrides, `.envrc`, bundled `.git/config` and hooks, zip-slip, archive bombs), credential harvesting and `curl`/`wget` upload/POST exfil sinks, AI-agent traps (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.gemini/settings.json`, `.mcp.json`), and invisible Unicode steganography (zero-width, bidi overrides, Tag block, Variation Selectors, Hangul Fillers).
- **What it does not promise:** Not proof against Linux kernel container-escape zero-days (use a throwaway cloud VM for nation-state threats), and not a magic prompt-injection sanitizer. Always review `HIGH RISK` flags with your own eyes before trusting downloaded code.

Use an unauthenticated clone URL without a query string or fragment. Remote clone requires a container runtime. Local archive fallback requires Python 3. The Lab checks a fixed list of obvious credential paths. It cannot identify every secret, so inspect only inputs you are willing to stage.

## Commands

```bash
# Check Docker/Podman availability
00system lab check

# Inspect a Git URL, local directory, or .zip/.tar archive
00system lab inspect https://github.com/someone/repo
00system lab inspect ./archive.zip
00system lab inspect ./local-dir --json
00system lab inspect ./local-dir --no-container

# Open an offline disposable shell (exit destroys container & volume)
00system lab shell https://github.com/someone/repo
00system lab shell ./local-dir --net   # network enabled (still zero host mounts)
```

Exit codes for `inspect`: `0` (`CLEAN` or `CAUTION`), `2` (`HIGH_RISK`), `1` (error).

## How container isolation works

When Docker or Podman is available, `00system lab` uses a **two-stage ephemeral named volume** (`00lab-<pid>-<uuid>`) with tracked container IDs, hard timeouts, signal handlers (`SIGINT`/`SIGTERM`), forced container removal on error/timeout, and verified volume removal (`volume inspect` check):

1. **Stage 1 (Staging):**
   - Remote Git URLs clone with hardened git flags (`protocol.ext.allow=never`, `protocol.file.allow=never`, `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.symlinks=false`, `--no-recurse-submodules`) into the ephemeral volume.
   - Local paths refuse home/system roots and exact secret target names (`.ssh`, `.aws`, `.gnupg`, `.env`, `.envrc`, `.netrc`, `.docker`, `.kube`, `credentials`, `gcloud`), and stream-walk the entire tree admitted to staging (failing closed past 20,000 entries, 5,000 dirs, or depth 32) to refuse nested credential files/directories (including `.env`, `.envrc`, `credentials`, `.ssh`, `.aws`, `.gnupg`) or credential symlinks. Staging runs offline (`--network none`) over `stdin` with zero host bind mounts and unpacks archives via `extract.py` (immutable private input snapshot, bounded-decompression streaming tar with per-member PAX/GNU header byte caps, full ZIP/ZIP64 input and central-directory size preflight bound to the parser's exact end record, rejecting path traversal, symlinks/hardlinks, device nodes, >20,000 entries, >5,000 directories, depth >32, and >512 MiB unpacked bytes).
2. **Stage 2 (Execution):**
   - `inspect` runs offline (`--network none`), `--read-only` rootfs, `--tmpfs /tmp:rw,noexec,nosuid,size=64m`, `--cap-drop ALL`, `--security-opt no-new-privileges`, non-root user (`65534:65534` on Docker, `--userns=keep-id` on Podman), with the volume mounted `:ro`.
   - `shell` runs offline by default (`--network none`) with the volume mounted `:rw` (exec permitted so `npm install`/`pytest`/`cargo test` work inside the throwaway box) and verifies volume removal on exit or signal.

If Docker/Podman is not installed, `00system lab inspect` on local directories and archives falls back cleanly to strict read-only static scanning (applying the same `extract.py` input/central-directory/entry/directory/depth/byte quotas) with a clear banner noting container isolation is inactive.

## Safe for terminals and AI assistants (`--json`)

- **Verdict accuracy:** `verdict` and `counts` are computed from ALL unique detections and incomplete-coverage flags (`limit_hit` across files/dirs/symlinks, oversized/binary/media/minified gaps) before capping displayed findings at 500, and high-severity findings are prioritized so info noise cannot hide them. Reaching the entry scan cap or recording any coverage gap (including uninspected media/PDF files) prevents a `CLEAN` verdict.
- **Terminal display:** All rendered paths and targets escape ASCII/C1 control characters (including ANSI escapes) and invisible/bidi Unicode into `\uXXXX` notation. Tool/extractor errors map to fixed scanner-authored diagnostics rather than echoing raw untrusted stderr.
- **`--json` output:** Emits opaque path references (`file_ref`, `file_sha256`, safe `ext`), `target_sha256`, `severity`, `category`, `indicator`, `line`, scanner-authored `detail`, full `counts`, truncation counters, and `coverage_gaps` - never raw untrusted filenames, target strings, or README/comment prose.
