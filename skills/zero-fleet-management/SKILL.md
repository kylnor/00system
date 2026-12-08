---
name: zero-fleet-management
description: Audit, harden, load-balance, and maintain a multi-machine Linux and macOS fleet for 00system and T3 Code over Tailscale and SSH. Use when Zero is asked to inspect fleet health, prepare or harden hosts, pick a build/worker node, or run standing nightly maintenance.
---

# Zero Fleet Management

Keep a multi-machine fleet of Linux servers and Macs healthy, balanced, and predictable for `00system`, T3 Code Linked Environments, and local AI coding harnesses.

This skill operates under Zero's house rules:

- **Separate rooms:** Run fleet audits, host prep, and maintenance from Zero's own thread, not inside an active feature-coding thread.
- **Opt-in host changes:** Discovery and audits are read-only. Never install systemd units, change `tailscale serve`, upgrade packages, or reboot a host without explicit owner confirmation (or an owner-approved standing schedule).
- **Backup before modifying:** Before editing any systemd unit, drop-in, or host config, save a timestamped backup copy and cite its rollback path.
- **Proof over reassurance:** Report exact hostnames, exit codes, and observed outputs. Lead with what is broken, drifted, or constrained, not a parade of green checkmarks.
- **No secrets in chat or config:** Never print tokens, SSH private keys, sudo passwords, or T3 pairing codes in chat.

---

## 1. Discovery & Health Audit (Read-Only)

Run a read-only pass whenever onboarding a fleet, checking drift, or diagnosing slow builds.

### Step 1: Collect reachable hosts

Gather host candidates from three sources and reconcile them into one list:

1. **Tailscale:** `tailscale status --json` (or `tailscale status`) for online peers, OS, and Tailscale IPs.
2. **SSH config:** Parse host aliases from `~/.ssh/config` (ignore wildcards `*` and private key contents).
3. **T3 Linked Environments:** Call `t3_environment_links` (when running inside T3 Code) to map linked `environmentId` values to hostnames.

### Step 2: Inventory each reachable host

Probe each reachable host over SSH with `BatchMode=yes` and a short connect timeout (`-o ConnectTimeout=3`). Never hang on sleeping laptops; mark them `unreachable (asleep/offline)`.

**Linux probe:**

```bash
ssh -o BatchMode=yes -o ConnectTimeout=3 <host> '
  echo "OS=$(. /etc/os-release && echo "$PRETTY_NAME")"
  echo "KERNEL=$(uname -r)"
  echo "CORES=$(nproc)"
  echo "LOAD=$(awk "{print \$1, \$2, \$3}" /proc/loadavg)"
  echo "MEM_AVAIL_GB=$(awk "/MemAvailable:/{printf \"%.1f\", \$2/1024/1024}" /proc/meminfo)"
  echo "DISK_ROOT=$(df -h / | awk "NR==2{print \$5 \" used (\" \$4 \" free)\"}")"
  echo "REBOOT_REQ=$(test -f /var/run/reboot-required && echo yes || echo no)"
  for bin in claude codex agy pnpm gh docker t3 00system; do
    if command -v "$bin" >/dev/null 2>&1; then
      echo "BIN_${bin}=$("$bin" --version 2>/dev/null | head -n1 || echo installed)"
    else
      echo "BIN_${bin}=missing"
    fi
  done
  echo "FAILED_UNITS=$(systemctl --failed --no-legend --no-pager 2>/dev/null | wc -l)"
'
```

**macOS probe:**

```bash
ssh -o BatchMode=yes -o ConnectTimeout=3 <host> '
  export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin"
  echo "OS=macOS $(sw_vers -productVersion) ($(uname -m))"
  echo "CORES=$(sysctl -n hw.ncpu)"
  echo "LOAD=$(sysctl -n vm.loadavg | awk "{print \$2, \$3, \$4}")"
  psize=$(sysctl -n hw.pagesize)
  echo "MEM_AVAIL_GB=$(vm_stat | awk -v ps="$psize" "/Pages free|Pages inactive|Pages speculative/{gsub(/\./,\"\",\$NF); s+=\$NF} END{printf \"%.1f\", s*ps/1024/1024/1024}")"
  echo "DISK_ROOT=$(df -h / | awk "NR==2{print \$5 \" used (\" \$4 \" free)\"}")"
  for bin in claude codex agy pnpm gh docker t3 00system; do
    if command -v "$bin" >/dev/null 2>&1; then
      echo "BIN_${bin}=$("$bin" --version 2>/dev/null | head -n1 || echo installed)"
    else
      echo "BIN_${bin}=missing"
    fi
  done
'
```

### Step 3: Surface drift and bottlenecks

Report findings first, then a compact inventory table:

- **Critical / Broken:** Failed systemd units, disk above 85% full, unreachable always-on Linux servers, GPU driver/kernel mismatch, broken SSH batch auth.
- **Drift:** CLI version skew across nodes (`claude`, `codex`, `agy`, `pnpm`, `gh`, `t3`, `00system`), missing `t3_environment_links` pairing, or pending `/var/run/reboot-required`.
- **Bottlenecks:** Sustained load above core count, low available RAM, or unthrottled test runners starving CI/hub workloads.

---

## 2. Host Preparation & Hardening (Opt-In, User-Confirmed)

Present the exact diff and target host(s) to the owner and wait for confirmation before applying any change below. Full drop-in templates and commands live in [references/systemd-templates.md](references/systemd-templates.md).

### A. Safe concurrency guardrails (`t3code.service` drop-in)

Prevent parallel AI coding workers and test suites (`vitest`, `make`, Node builds) from exhausting CPU/RAM or starving CI runners on the same host:

- Install a drop-in at `/etc/systemd/system/t3code.service.d/10-concurrency.conf` (or user unit equivalent `~/.config/systemd/user/t3code.service.d/10-concurrency.conf`).
- Export safe defaults: `VITEST_MAX_THREADS`, `VITEST_MAX_WORKERS`, `MAKEFLAGS`, and optional systemd `CPUQuota=` / `MemoryHigh=` caps sized to the host's cores and RAM.
- Reload (`systemctl daemon-reload`), restart only when no active workers are running, and verify with `systemctl show t3code.service -p Environment`.

### B. Boot-order hardening (`docker.service` waiting on `tailscaled.service`)

When Docker containers bind explicit Tailscale IPs (e.g., `100.64.x.y:port`), a cold reboot can start `docker.service` before `tailscaled.service` brings up `tailscale0`, leaving containers failed until manual restart.

- Install a drop-in at `/etc/systemd/system/docker.service.d/10-wait-tailscale.conf` with `After=tailscaled.service` and `Wants=tailscaled.service` (plus an optional `ExecStartPre` wait loop for a Tailscale IPv4 address).
- Verify with `systemd-analyze verify docker.service` and `systemctl cat docker.service`.

### C. Headless Linux `t3 serve` + `tailscale serve` HTTPS pairing

For headless Linux worker nodes that join T3 Code as Linked Environments:

1. Run `t3 serve` bound strictly to loopback (`127.0.0.1:<port>`) under a supervised `systemd` unit.
2. Expose it privately over your tailnet with `tailscale serve --bg http://127.0.0.1:<port>`.
3. Verify `tailscale serve status` shows HTTPS forwarding to loopback only (never Funnel / public internet).
4. Pair from T3 Code using `t3_environment_link` (never paste pairing codes into chat).

---

## 3. CI-Aware Load Balancing (`fleet-pick`)

Route heavy local builds, test runs, and delegated workers to the healthiest eligible node while keeping the hub responsive and CI runners unstarved.

### Configuration

Copy [references/fleet.example.json](references/fleet.example.json) to `~/.config/00system/fleet.json` (or pass `--config <path>` / set `ZEROSYSTEM_FLEET_CONFIG`) and fill in your real hosts, SSH aliases, core counts, thresholds, and optional T3 `env_id` values from `t3_environment_links`.

### Running the picker

```bash
# Full ranked table + recommended host
python3 scripts/fleet-pick.py

# Linux-only (e.g., for Docker/Linux builds)
python3 scripts/fleet-pick.py --linux

# macOS-only (e.g., for Xcode/iOS builds)
python3 scripts/fleet-pick.py --macos

# Machine-readable outputs for scripts and orchestrators
python3 scripts/fleet-pick.py --best-only
python3 scripts/fleet-pick.py --json
```

### Selection rules

- **CI / VM protection:** Any host marked `"ci_host": true` with matching active CI or VM processes (default patterns: `Runner.Worker`, `qemu-system-x86`, `gitlab-runner`) is marked ineligible (`CI active`) so interactive work never starves CI.
- **Load & RAM gates:** Hosts with `load1 > max_load` or `avail_gb < min_avail_gb` are marked ineligible.
- **Hub protection:** Hosts marked `"hub": true` receive a configurable `hub_penalty` (default `+0.25` on normalized load ratio) so work naturally offloads to idle workers first, falling back to the hub only when workers are busy or offline.
- **Clean failure:** If no host is eligible, `fleet-pick.py` still prints the diagnostic table and exits non-zero (`2`) so callers do not blindly dispatch onto an overloaded or unreachable node.

---

## 4. Standing Nightly Maintenance & Update Watch

Full runbook, quiet-gate commands, and verification checklist live in [references/nightly-maintenance.md](references/nightly-maintenance.md), and the reference planner lives in [scripts/fleet-maint.py](scripts/fleet-maint.py).

- **Read-only by default (planner only):** `scripts/fleet-maint.py` probes hosts and emits a maintenance plan without executing upgrades or reboots directly. Default execution (`python3 scripts/fleet-maint.py`) is strictly read-only and plans zero mutations. Including package upgrades (`--apply-upgrades`) or reboots (`--allow-reboot`) in the plan requires separate, explicit owner authorization.

### Linux servers (distro-gated, quiet-gated, staggered)

1. **Distro gate first:** Inspect `/etc/os-release` (`ID` and `ID_LIKE`). Apply `apt-get` guidance **only** to explicitly identified Debian or Ubuntu hosts (`debian` / `ubuntu`). Other or unknown distributions (such as Arch-based, Fedora/RHEL, Alpine, or missing `os-release`) must report `unsupported` and never fall through to `apt-get`.
2. **Quiet gate:** Before upgrading or rebooting an eligible Debian/Ubuntu server, verify no active CI/VM jobs (`Runner.Worker`, `qemu-system-x86`), low 1-minute load, and no active build/agent sessions. If busy, skip that host and log why.
3. **Safe upgrades only (separate opt-in):** Only when package upgrades are explicitly authorized (`--apply-upgrades`), run `sudo apt-get update && sudo DEBIAN_FRONTEND=noninteractive apt-get upgrade -y`. **Never** run unattended `dist-upgrade` or `full-upgrade` (kernel/package removals require owner review).
4. **Reboot only when authorized and strictly required:** Only when reboots are separately authorized (`--allow-reboot`), reboot **only** if `/var/run/reboot-required` exists OR `nvidia-smi` exits nonzero with explicit `Driver/library version mismatch` output. Always capture `nvidia-smi` exit code and stderr/stdout; per NVIDIA's documented return values, generic or unknown GPU failures must be reported for investigation and **never** trigger a reboot.
5. **Staggered order:** Always process remote worker nodes one at a time first, and the hub node **last**. Never reboot two hosts at once.
6. **Post-reboot verification:** Wait for SSH + Tailscale to return, then verify `systemctl --failed` is empty, `tailscale status` is online, required services (`docker`, `t3code`, etc.) are `active`, and `nvidia-smi` (if GPU host) succeeds before moving to the next host. If verification fails, stop the rollout immediately and surface to **Needs input**.

### Macs / laptops (read-only watch, never auto-reboot)

1. **Read-only checks only:** Over SSH (skipping gracefully if asleep/offline), check:
   - `softwareupdate -l` (pending macOS updates)
   - `HOMEBREW_NO_AUTO_UPDATE=1 brew outdated --quiet` (pending Homebrew packages using cached metadata so the check stays strictly read-only)
   - CLI / T3 app version drift (`claude`, `codex`, `agy`, `t3`, `00system`)
2. **Hard rule:** **NEVER** auto-reboot a Mac or run unattended `softwareupdate -i` / `brew upgrade` on a laptop, even when `--apply-upgrades` or `--allow-reboot` is passed for Linux servers.
3. **Needs input escalation:** If macOS updates, T3 app updates, or significant CLI drift are waiting, do not touch the machine; report a concise summary under **Needs input** so the owner can update at their convenience.
