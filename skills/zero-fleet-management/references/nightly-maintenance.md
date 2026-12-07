# Standing Nightly Maintenance & Update Watch

Use this runbook for scheduled or on-demand nightly fleet maintenance. Linux servers and macOS machines follow different safety rules.

---

## 1. Linux Servers (Quiet-Gated, Safe, Staggered)

Always process **remote worker nodes first** (one at a time) and the **hub node last**. Never upgrade or reboot two hosts concurrently.

### Step 1: Quiet gate

Before touching a Linux host, verify it is quiet:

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

### Step 2: Safe package upgrade (never unattended `dist-upgrade`)

```bash
ssh -o BatchMode=yes <host> '
  sudo apt-get update -qq &&
  sudo DEBIAN_FRONTEND=noninteractive apt-get upgrade -y
'
```

**Hard rule:** Never run unattended `apt-get dist-upgrade` or `apt full-upgrade`. If packages are held back, report the held packages to the owner instead of forcing upgrades.

### Step 3: Check reboot requirement

Reboot **only** when at least one of these two conditions is true:

1. `/var/run/reboot-required` exists.
2. A GPU host has a driver/library version mismatch:
   ```bash
   if command -v nvidia-smi >/dev/null 2>&1; then
     nvidia-smi >/dev/null 2>&1 || echo "GPU_MISMATCH=yes"
   fi
   ```

If neither condition is true, **do not reboot**. Record the host as upgraded and clean, and move to the next host.

### Step 4: Staggered reboot and post-reboot health verification

If a reboot is required:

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
       echo "GPU=$(nvidia-smi --query-gpu=name,driver_version --format=csv,noheader 2>&1 | head -n1)"
     fi
   '
   ```
4. **Stop on failure:** If the host does not return, has failed units, loses Tailscale, or a required service stays inactive, **halt the remaining rollout immediately** and surface the exact failure under **Needs input**.

Only after all remote Linux workers pass verification, repeat Steps 1 to 4 on the **hub** node last.

---

## 2. Macs / Laptops (Read-Only Watch, Never Auto-Reboot)

Macs and laptops are inspected read-only. If a laptop is asleep or off the network, record it as `asleep/offline` and move on.

**Hard rules:**
- **Never** run `sudo reboot` or `shutdown -r` on a Mac.
- **Never** run unattended `softwareupdate -i` or `brew upgrade` on a Mac.

### Read-only probe

```bash
ssh -o BatchMode=yes -o ConnectTimeout=3 <mac-host> '
  echo "OS=macOS $(sw_vers -productVersion)"
  echo "--- SOFTWAREUPDATE ---"
  softwareupdate -l 2>&1 | grep -E "^\s*\*|Label:|No new software available" || true
  echo "--- BREW_OUTDATED ---"
  if command -v brew >/dev/null 2>&1; then
    brew outdated --quiet || true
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

### Reporting to **Needs input**

- If no macOS updates, Homebrew updates, or CLI/T3 version drift are waiting, log one clean line and do not interrupt the owner.
- If a macOS update, T3 app update, or meaningful CLI drift is waiting, surface it under **Needs input** with the exact host name, pending update labels, and drift list so the owner can apply it when convenient.
