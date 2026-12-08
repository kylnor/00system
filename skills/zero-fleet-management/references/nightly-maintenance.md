# Standing Nightly Maintenance & Update Watch

Use this runbook (and the `scripts/fleet-maint.py` planner) for scheduled or on-demand nightly fleet maintenance.

**Read-only by default:** First run and default execution are strictly read-only and emit no package changes or reboots. `scripts/fleet-maint.py` is a planner only (it does not execute upgrades or reboots directly); `--apply-upgrades` and `--allow-reboot` separately authorize including those commands in the emitted plan for owner/Zero execution.

---

## 1. Linux Servers (Distro-Gated, Quiet-Gated, Staggered)

Always process **remote worker nodes first** (one at a time) and the **hub node last**. Never upgrade or reboot two hosts concurrently.

### Step 1: Identify distribution before choosing any package manager

Inspect `/etc/os-release` on every Linux host first:

```bash
ssh -o BatchMode=yes -o ConnectTimeout=3 <host> '
  if [ -r /etc/os-release ]; then
    . /etc/os-release
    echo "OS_ID=${ID:-unknown}"
    echo "OS_ID_LIKE=${ID_LIKE:-}"
  else
    echo "OS_ID=unknown"
    echo "OS_ID_LIKE="
  fi
'
```

- **Supported for `apt-get`:** Only hosts explicitly identified as Debian or Ubuntu (`OS_ID` is `debian` or `ubuntu`, or `OS_ID_LIKE` contains `debian` or `ubuntu`).
- **Unsupported / unknown distributions:** Any non-Debian Linux host (for example, Arch, CachyOS, EndeavourOS, Fedora, RHEL, Alpine, or missing `/etc/os-release`) must report `unsupported` and stop. Never fall through to `apt-get` on an unsupported or unknown distribution.

### Step 2: Quiet gate

Before touching an eligible Debian/Ubuntu host, verify it is quiet:

```bash
ssh -o BatchMode=yes -o ConnectTimeout=3 <host> '
  load1=$(awk "{print \$1}" /proc/loadavg)
  cores=$(nproc)
  ci=$(ps -eo comm= | grep -cE "^(Runner\.Worker|qemu-system-x86|gitlab-runner)$" || true)
  echo "load1=$load1 cores=$cores ci_jobs=$ci"
'
```

Skip the host for tonight if:
- `ci_jobs > 0`
- `load1` exceeds half of `cores`
- Active interactive builds or agent runs are in progress on that host

### Step 3: Safe package upgrade on Debian/Ubuntu (opt-in only)

In default read-only mode, do **not** run package upgrades; report host status only.

Only when package upgrades are explicitly authorized by the owner (`--apply-upgrades`), and only on an explicitly identified Debian/Ubuntu host that passed the quiet gate:

```bash
ssh -o BatchMode=yes <host> '
  sudo apt-get update -qq &&
  sudo DEBIAN_FRONTEND=noninteractive apt-get upgrade -y
'
```

**Hard rule:** Never run unattended `apt-get dist-upgrade` or `apt full-upgrade`. If packages are held back, report the held packages to the owner instead of forcing upgrades.

### Step 4: Inspect reboot requirement and NVIDIA GPU health

Check `/var/run/reboot-required` and capture full `nvidia-smi` output and exit code (never discard stderr/stdout):

```bash
ssh -o BatchMode=yes -o ConnectTimeout=5 <host> '
  echo "REBOOT_REQ=$(test -f /var/run/reboot-required && echo yes || echo no)"
  if command -v nvidia-smi >/dev/null 2>&1; then
    gpu_out=$(nvidia-smi 2>&1)
    gpu_rc=$?
    echo "GPU_RC=$gpu_rc"
    if [ "$gpu_rc" -eq 0 ]; then
      echo "GPU_STATE=ok"
    elif printf "%s\n" "$gpu_out" | grep -qi "driver/library version mismatch"; then
      echo "GPU_STATE=driver_mismatch"
    else
      echo "GPU_STATE=error_investigate"
      printf "GPU_OUTPUT=%s\n" "$(printf "%s" "$gpu_out" | tr "\n" " " | cut -c1-300)"
    fi
  else
    echo "GPU_STATE=absent"
  fi
'
```

Why this matters: NVIDIA documents multiple distinct non-zero `nvidia-smi` return values (https://docs.nvidia.com/deploy/nvidia-smi/index.html#return-value), including driver communication failures, missing devices, permission errors, ECC/thermal faults, and generic NVML errors.

- **`GPU_STATE=driver_mismatch`:** Explicit `Driver/library version mismatch` output. Eligible for reboot **only** when reboots are separately authorized (`--allow-reboot`).
- **`GPU_STATE=error_investigate`:** Any other non-zero `nvidia-smi` exit code. Surface the exact exit code and captured output under **Needs input** for investigation. **Never** trigger a reboot for an unknown or generic GPU error.

### Step 5: Staggered reboot and post-reboot health verification (opt-in only)

Reboot **only** when:
1. Reboots are separately authorized by the owner (`--allow-reboot`), **and**
2. The host is an explicitly supported Debian/Ubuntu server that passed the quiet gate, **and**
3. `/var/run/reboot-required` exists **or** `GPU_STATE=driver_mismatch` (never on `GPU_STATE=error_investigate`).

If all conditions hold:

1. Issue `sudo systemctl reboot` on that single host.
2. Wait for the host to go down and come back (poll SSH with `ConnectTimeout=3` up to 5 minutes).
3. Run post-reboot verification:
   ```bash
   ssh -o BatchMode=yes -o ConnectTimeout=5 <host> '
     echo "UPTIME=$(uptime -p)"
     echo "REBOOT_REQ=$(test -f /var/run/reboot-required && echo yes || echo no)"
     echo "TAILSCALE=$(tailscale status --self=true --peers=false >/dev/null 2>&1 && echo ok || echo fail)"
     echo "FAILED_UNITS=$(systemctl --failed --no-legend --no-pager | wc -l)"
     for svc in docker t3code; do
       if systemctl list-unit-files "${svc}.service" --no-legend 2>/dev/null | grep -q .; then
         echo "SVC_${svc}=$(systemctl is-active "${svc}.service" || true)"
       fi
     done
     if command -v nvidia-smi >/dev/null 2>&1; then
       gpu_out=$(nvidia-smi --query-gpu=name,driver_version --format=csv,noheader 2>&1)
       gpu_rc=$?
       echo "GPU_RC=$gpu_rc"
       echo "GPU=$(printf "%s" "$gpu_out" | head -n1)"
     fi
   '
   ```
4. **Stop on failure:** If the host does not return, has failed units, loses Tailscale, a required service stays inactive, or `GPU_RC` is non-zero, **halt the remaining rollout immediately** and surface the exact failure under **Needs input**.

Only after all remote Debian/Ubuntu workers pass verification, repeat Steps 1 to 5 on the **hub** node last.

---

## 2. Macs / Laptops (Read-Only Watch, Never Auto-Reboot)

Macs and laptops are inspected read-only regardless of Linux opt-in flags. If a laptop is asleep or off the network, record it as `offline` and move on.

**Hard rules:**
- **Never** run `sudo reboot` or `shutdown -r` on a Mac.
- **Never** run unattended `softwareupdate -i` or `brew upgrade` on a Mac.

### Read-only probe

```bash
ssh -o BatchMode=yes -o ConnectTimeout=3 <mac-host> '
  export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin"
  echo "OS=macOS $(sw_vers -productVersion)"
  echo "--- SOFTWAREUPDATE ---"
  sw_out=$(softwareupdate -l 2>&1)
  sw_rc=$?
  echo "SW_RC=$sw_rc"
  if [ "$sw_rc" -eq 0 ]; then
    printf "%s\n" "$sw_out" | grep -E "^\s*\*|Label:|No new software available" || true
  else
    printf "SW_ERR=%s\n" "$sw_out"
  fi
  echo "--- BREW_OUTDATED ---"
  if command -v brew >/dev/null 2>&1; then
    bo_err_file=$(mktemp)
    bo_out=$(HOMEBREW_NO_AUTO_UPDATE=1 brew outdated --quiet 2>"$bo_err_file")
    bo_rc=$?
    bo_err=$(cat "$bo_err_file")
    rm -f "$bo_err_file"
    echo "BREW_RC=$bo_rc"
    if [ "$bo_rc" -eq 0 ]; then
      printf "%s\n" "$bo_out"
    else
      printf "BREW_ERR=%s\n" "${bo_err:-$bo_out}"
    fi
  else
    echo "brew=missing"
  fi
  echo "--- VERSIONS ---"
  for bin in claude codex agy t3 00system; do
    if command -v "$bin" >/dev/null 2>&1; then
      echo "${bin}=$("$bin" --version 2>/dev/null | head -n1 || echo installed)"
    else
      echo "${bin}=missing"
    fi
  done
'
```

Note: `HOMEBREW_NO_AUTO_UPDATE=1` checks against cached Homebrew metadata so the watch stays strictly read-only and does not trigger an implicit `brew update`.

### Reporting to **Needs input**

- If no macOS updates, Homebrew updates, or CLI/T3 version drift are waiting, log one clean line and do not interrupt the owner.
- If a macOS update, T3 app update, or meaningful CLI drift is waiting, surface it under **Needs input** with the exact host name, pending update labels, and drift list so the owner can apply it when convenient.
