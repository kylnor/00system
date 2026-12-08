#!/usr/bin/env python3
"""Read-only-first nightly maintenance planner for 00system Zero.

Default behavior is strictly read-only: it probes hosts, validates distro support,
classifies NVIDIA GPU errors without discarding output, checks quiet gates, and emits
zero mutations. This script is a planner only (it never executes upgrades or reboots
directly); package upgrades (--apply-upgrades) and reboots (--allow-reboot) require
separate, explicit opt-in flags to include planned commands for explicitly identified
Debian/Ubuntu servers that pass the quiet gate.

Usage:
  fleet-maint.py                        # read-only audit (no mutations planned)
  fleet-maint.py --json                 # machine-readable JSON plan/report
  fleet-maint.py --apply-upgrades       # plan opt-in Debian/Ubuntu apt-get upgrade (no reboot)
  fleet-maint.py --allow-reboot         # plan opt-in staggered reboot if strictly required
  fleet-maint.py --apply-upgrades --allow-reboot  # plan both opt-ins
"""
import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "00system" / "fleet.json"
DEFAULT_CI_PROCESSES = ["Runner.Worker", "qemu-system-x86", "gitlab-runner"]
SAFE_PROCESS_RE = re.compile(r"^[A-Za-z0-9._-]+$")
DEBIAN_FAMILY = {"debian", "ubuntu"}
GPU_MISMATCH_NEEDLE = "driver/library version mismatch"


def load_config(config_path):
    path = Path(config_path).expanduser()
    if not path.is_file():
        raise FileNotFoundError(
            f"Fleet config not found at {path}. "
            "Copy references/fleet.example.json to ~/.config/00system/fleet.json "
            "or pass --config <path>."
        )
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("hosts"), list) or not data["hosts"]:
        raise ValueError(f"Invalid fleet config at {path}: expected a JSON object with a non-empty 'hosts' array.")

    ci_processes = data.get("ci_processes", DEFAULT_CI_PROCESSES)
    if not isinstance(ci_processes, list) or not all(isinstance(p, str) and SAFE_PROCESS_RE.match(p) for p in ci_processes):
        raise ValueError("Invalid 'ci_processes' in fleet config: expected list of safe process names.")

    hosts = []
    for idx, raw in enumerate(data["hosts"]):
        if not isinstance(raw, dict):
            raise ValueError(f"Host entry at index {idx} must be an object.")
        name = raw.get("name")
        os_name = raw.get("os")
        cores = raw.get("cores")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"Host entry at index {idx} is missing a valid 'name'.")
        if os_name not in ("linux", "macos"):
            raise ValueError(f"Host '{name}' has unsupported os '{os_name}' (expected 'linux' or 'macos').")
        if isinstance(cores, bool) or not isinstance(cores, (int, float)) or int(cores) < 1:
            raise ValueError(f"Host '{name}' must specify numeric 'cores' >= 1.")
        ssh_target = raw.get("ssh")
        if ssh_target is not None and (not isinstance(ssh_target, str) or not ssh_target.strip()):
            raise ValueError(f"Host '{name}' has invalid 'ssh' target.")
        hosts.append({
            "name": name.strip(),
            "os": os_name,
            "ssh": ssh_target.strip() if isinstance(ssh_target, str) else None,
            "cores": int(cores),
            "hub": bool(raw.get("hub", False)),
            "ci_host": bool(raw.get("ci_host", False)),
        })

    return {"ci_processes": ci_processes, "hosts": hosts}


def classify_linux_distro(os_id, os_id_like=""):
    """Return ('debian_ubuntu', label) only for explicitly identified Debian/Ubuntu hosts."""
    norm_id = (os_id or "").strip().lower().strip('"')
    like_tokens = {
        tok.strip().lower().strip('"')
        for tok in re.split(r"[\s,]+", os_id_like or "")
        if tok.strip()
    }
    if norm_id in DEBIAN_FAMILY or (like_tokens & DEBIAN_FAMILY):
        return "debian_ubuntu", norm_id or "debian"
    label = norm_id if norm_id else "unknown"
    return "unsupported", label


def classify_nvidia_smi(present, exit_code=0, output=""):
    """Classify nvidia-smi result without collapsing generic failures into driver mismatch."""
    if not present:
        return "absent", None
    if exit_code == 0:
        return "ok", None
    text = (output or "").strip()
    if GPU_MISMATCH_NEEDLE in text.lower():
        return "driver_mismatch", text or f"nvidia-smi exited {exit_code} with driver/library version mismatch"
    detail = text if text else f"nvidia-smi exited {exit_code} with no output"
    return "error_investigate", f"exit {exit_code}: {detail}"


def _run_ssh(ssh_target, script, timeout_s, cmd_timeout_s=None):
    effective_timeout = cmd_timeout_s if cmd_timeout_s is not None else timeout_s + 10
    cmd = ["bash", "-c", script] if ssh_target is None else [
        "ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={timeout_s}", ssh_target, script
    ]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=effective_timeout)


def _format_planned_command(host, command):
    if host.get("ssh"):
        return f"ssh -o BatchMode=yes {shlex.quote(host['ssh'])} {shlex.quote(command)}"
    return command


def probe_linux_host(host, ci_processes, timeout_s, cmd_timeout_s=None):
    effective_timeout = cmd_timeout_s if cmd_timeout_s is not None else timeout_s + 10
    ci_regex = "^(" + "|".join(re.escape(p) for p in ci_processes) + ")$" if ci_processes else ""
    ci_cmd = f"ps -eo comm= | grep -cE '{ci_regex}' || true" if (host["ci_host"] and ci_regex) else "echo 0"
    script = (
        'if [ -r /etc/os-release ]; then . /etc/os-release; '
        'echo "OS_ID=${ID:-unknown}"; echo "OS_ID_LIKE=${ID_LIKE:-}"; '
        'else echo "OS_ID=unknown"; echo "OS_ID_LIKE="; fi; '
        'echo "LOAD1=$(awk \'{print $1}\' /proc/loadavg)"; '
        f'echo "CI_BUSY=$({ci_cmd})"; '
        'echo "REBOOT_REQ=$(test -f /var/run/reboot-required && echo yes || echo no)"; '
        'if command -v nvidia-smi >/dev/null 2>&1; then '
        '  echo "GPU_PRESENT=yes"; '
        '  gpu_out=$(nvidia-smi 2>&1); gpu_rc=$?; '
        '  echo "GPU_RC=$gpu_rc"; '
        '  printf "GPU_OUT=%s\\n" "$(printf "%s" "$gpu_out" | tr "\\n" " " | cut -c1-300)"; '
        'else echo "GPU_PRESENT=no"; fi'
    )
    try:
        res = _run_ssh(host["ssh"], script, timeout_s, cmd_timeout_s=effective_timeout)
    except subprocess.TimeoutExpired:
        return {"reachable": True, "timed_out": True, "timeout_s": effective_timeout}
    if res.returncode != 0:
        return {"reachable": False, "reason": "unreachable"}
    kv = {}
    for line in res.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    return {
        "reachable": True,
        "os_id": kv.get("OS_ID", "unknown"),
        "os_id_like": kv.get("OS_ID_LIKE", ""),
        "load1": float(kv.get("LOAD1", "0")),
        "ci_busy": int(kv.get("CI_BUSY", "0")),
        "reboot_required": kv.get("REBOOT_REQ") == "yes",
        "gpu_present": kv.get("GPU_PRESENT") == "yes",
        "gpu_rc": int(kv.get("GPU_RC", "0")) if kv.get("GPU_PRESENT") == "yes" else 0,
        "gpu_output": kv.get("GPU_OUT", ""),
    }


def probe_macos_host(host, timeout_s, cmd_timeout_s=None):
    effective_timeout = cmd_timeout_s if cmd_timeout_s is not None else timeout_s + 45
    script = (
        'export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"; '
        'echo "MACOS_VER=$(sw_vers -productVersion)"; '
        'sw_out=$(softwareupdate -l 2>&1); sw_rc=$?; '
        'echo "SW_RC=$sw_rc"; '
        'if [ "$sw_rc" -eq 0 ]; then '
        '  sw=$(printf "%s\\n" "$sw_out" | grep -E "^\\s*\\*|Label:" || true); '
        '  printf "SOFTWAREUPDATE=%s\\n" "$(printf "%s" "$sw" | tr "\\n" ";" | cut -c1-300)"; '
        'else '
        '  printf "SW_ERR=%s\\n" "$(printf "%s" "$sw_out" | tr "\\n" " " | cut -c1-300)"; '
        'fi; '
        'if command -v brew >/dev/null 2>&1; then '
        '  echo "BREW_PRESENT=yes"; '
        '  bo_err_file=$(mktemp); '
        '  bo_out=$(HOMEBREW_NO_AUTO_UPDATE=1 brew outdated --quiet 2>"$bo_err_file"); bo_rc=$?; '
        '  bo_err=$(cat "$bo_err_file"); rm -f "$bo_err_file"; '
        '  echo "BREW_RC=$bo_rc"; '
        '  if [ "$bo_rc" -eq 0 ]; then '
        '    bo=$(printf "%s\\n" "$bo_out" | tr "\\n" "," | sed "s/,$//"); '
        '    echo "BREW_OUTDATED=$bo"; '
        '  else '
        '    err_msg="${bo_err:-$bo_out}"; '
        '    printf "BREW_ERR=%s\\n" "$(printf "%s" "$err_msg" | tr "\\n" " " | cut -c1-300)"; '
        '  fi; '
        'else '
        '  echo "BREW_PRESENT=no"; echo "BREW_RC=0"; echo "BREW_OUTDATED="; '
        'fi'
    )
    try:
        res = _run_ssh(host["ssh"], script, timeout_s, cmd_timeout_s=effective_timeout)
    except subprocess.TimeoutExpired:
        return {"reachable": True, "timed_out": True, "timeout_s": effective_timeout}
    if res.returncode != 0:
        return {"reachable": False, "reason": "offline"}
    kv = {}
    for line in res.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    sw_items = [s.strip() for s in kv.get("SOFTWAREUPDATE", "").split(";") if s.strip()]
    brew_items = [b.strip() for b in kv.get("BREW_OUTDATED", "").split(",") if b.strip()]
    return {
        "reachable": True,
        "macos_version": kv.get("MACOS_VER", "unknown"),
        "softwareupdate_rc": int(kv.get("SW_RC", "0")),
        "softwareupdate_error": kv.get("SW_ERR", ""),
        "softwareupdate_pending": sw_items,
        "brew_present": kv.get("BREW_PRESENT", "yes") == "yes",
        "brew_rc": int(kv.get("BREW_RC", "0")),
        "brew_error": kv.get("BREW_ERR", ""),
        "brew_outdated": brew_items,
    }


def evaluate_host(host, probe, apply_upgrades, allow_reboot):
    """Evaluate one host and return its structured report plus any authorized mutations."""
    report = {
        "name": host["name"],
        "os": host["os"],
        "hub": host["hub"],
        "reachable": bool(probe.get("reachable")),
        "status": "ok",
        "needs_input": False,
        "notes": [],
        "mutations": [],
    }

    if not report["reachable"]:
        report["status"] = "offline"
        report["notes"].append(probe.get("reason", "unreachable"))
        return report

    if probe.get("timed_out"):
        report["status"] = "needs_input"
        report["needs_input"] = True
        report["notes"].append(
            f"probe timed out after {probe.get('timeout_s', 'unknown')}s"
        )
        return report

    if host["os"] == "macos":
        sw = probe.get("softwareupdate_pending") or []
        brew = probe.get("brew_outdated") or []
        sw_rc = int(probe.get("softwareupdate_rc", 0))
        sw_err = (probe.get("softwareupdate_error") or "").strip()
        brew_present = bool(probe.get("brew_present", True))
        brew_rc = int(probe.get("brew_rc", 0))
        brew_err = (probe.get("brew_error") or "").strip()

        report["macos_version"] = probe.get("macos_version", "unknown")
        report["softwareupdate_pending"] = sw
        report["brew_outdated"] = brew
        report["brew_present"] = brew_present

        if sw_rc != 0:
            report["status"] = "needs_input"
            report["needs_input"] = True
            report["notes"].append(
                f"softwareupdate check failed (exit {sw_rc}): {sw_err or 'unknown error'}"
            )
        if brew_present and brew_rc != 0:
            report["status"] = "needs_input"
            report["needs_input"] = True
            report["notes"].append(
                f"brew outdated check failed (exit {brew_rc}): {brew_err or 'unknown error'}"
            )
        if sw or brew:
            report["status"] = "needs_input"
            report["needs_input"] = True
            if sw:
                report["notes"].append(f"macOS updates waiting: {', '.join(sw)}")
            if brew:
                report["notes"].append(f"brew outdated: {', '.join(brew)}")
        elif not report["needs_input"]:
            if not brew_present:
                report["notes"].append("up to date (read-only watch; brew not installed)")
            else:
                report["notes"].append("up to date (read-only watch)")
        # Hard rule: Macs NEVER get automated upgrades or reboots.
        return report

    # Linux evaluation
    distro_support, distro_label = classify_linux_distro(
        probe.get("os_id", "unknown"),
        probe.get("os_id_like", ""),
    )
    report["distro"] = distro_label
    report["distro_support"] = distro_support

    gpu_state, gpu_detail = classify_nvidia_smi(
        bool(probe.get("gpu_present", False)),
        int(probe.get("gpu_rc", 0)),
        probe.get("gpu_output", ""),
    )
    report["gpu_state"] = gpu_state
    if gpu_detail:
        report["gpu_detail"] = gpu_detail

    if gpu_state == "error_investigate":
        report["needs_input"] = True
        report["notes"].append(f"GPU error requires investigation (no auto-reboot): {gpu_detail}")

    if distro_support != "debian_ubuntu":
        report["status"] = "unsupported"
        report["notes"].append(
            f"unsupported Linux distribution '{distro_label}' for apt maintenance; skipped"
        )
        return report

    # Quiet gate
    ci_busy = int(probe.get("ci_busy", 0)) if host["ci_host"] else 0
    load1 = float(probe.get("load1", 0.0))
    quiet_limit = host["cores"] * 0.5
    if ci_busy > 0:
        report["status"] = "busy_skipped"
        report["notes"].append(f"CI active ({ci_busy} jobs); skipped")
        return report
    if load1 > quiet_limit:
        report["status"] = "busy_skipped"
        report["notes"].append(f"load1 {load1:.2f} exceeds quiet gate {quiet_limit:.2f}; skipped")
        return report

    reboot_required = bool(probe.get("reboot_required", False))
    reboot_reason = None
    if gpu_state == "error_investigate":
        # Hard rule: never plan a reboot while an unknown GPU error requires investigation.
        if reboot_required:
            report["notes"].append(
                "reboot-required present, but reboot blocked while GPU error requires investigation"
            )
    elif reboot_required:
        reboot_reason = "/var/run/reboot-required"
    elif gpu_state == "driver_mismatch":
        reboot_reason = "nvidia-smi driver/library version mismatch"

    if apply_upgrades:
        report["mutations"].append({
            "action": "apt_upgrade",
            "command": _format_planned_command(
                host,
                "sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get upgrade -y",
            ),
        })
    else:
        report["notes"].append("read-only mode: apt upgrade not authorized")

    if reboot_reason:
        if allow_reboot:
            report["mutations"].append({
                "action": "reboot",
                "reason": reboot_reason,
                "command": _format_planned_command(host, "sudo systemctl reboot"),
            })
        else:
            report["needs_input"] = True
            report["notes"].append(f"reboot needed ({reboot_reason}), but --allow-reboot not authorized")

    if report["needs_input"]:
        report["status"] = "needs_input"
    elif report["mutations"]:
        report["status"] = "planned_mutations"
    else:
        report["status"] = "ok_readonly"

    return report


def order_hosts_staggered(hosts):
    """Remote Linux workers first, Macs, then hub last."""
    return sorted(hosts, key=lambda h: (1 if h["hub"] else 0, 0 if h["os"] == "linux" else 1, h["name"]))


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Read-only-first nightly fleet maintenance planner for 00system Zero (emits plans; does not execute mutations)."
    )
    ap.add_argument(
        "--config",
        default=os.environ.get("ZEROSYSTEM_FLEET_CONFIG", str(DEFAULT_CONFIG_PATH)),
        help="Path to fleet.json (default: ~/.config/00system/fleet.json or ZEROSYSTEM_FLEET_CONFIG)",
    )
    ap.add_argument(
        "--apply-upgrades",
        action="store_true",
        help="Opt-in: include safe Debian/Ubuntu apt-get upgrade commands in the emitted plan (never dist-upgrade).",
    )
    ap.add_argument(
        "--allow-reboot",
        action="store_true",
        help="Opt-in: include staggered reboot commands in the emitted plan for Debian/Ubuntu hosts only when /var/run/reboot-required or explicit NVIDIA driver/library mismatch exists.",
    )
    ap.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    ap.add_argument("--timeout", type=int, default=3, help="SSH connect timeout in seconds (default: 3)")
    ap.add_argument(
        "--probe-timeout",
        type=int,
        default=None,
        help="Override total probe command timeout in seconds (default: timeout+10 Linux, timeout+45 macOS)",
    )
    ap.add_argument("--probe-fixture", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    try:
        cfg = load_config(args.config)
    except Exception as exc:
        print(f"fleet-maint: {exc}", file=sys.stderr)
        return 1

    probe_overrides = None
    if args.probe_fixture:
        with Path(args.probe_fixture).open("r", encoding="utf-8") as f:
            probe_overrides = json.load(f)

    ordered = order_hosts_staggered(cfg["hosts"])
    reports = []
    for host in ordered:
        if probe_overrides is not None and host["name"] in probe_overrides:
            probe = dict(probe_overrides[host["name"]])
        else:
            try:
                if host["os"] == "linux":
                    probe = probe_linux_host(host, cfg["ci_processes"], args.timeout, args.probe_timeout)
                else:
                    probe = probe_macos_host(host, args.timeout, args.probe_timeout)
            except Exception as exc:
                probe = {"reachable": False, "reason": str(exc)}
        reports.append(evaluate_host(host, probe, args.apply_upgrades, args.allow_reboot))

    mode = "read_only"
    if args.apply_upgrades and args.allow_reboot:
        mode = "upgrades_and_reboot"
    elif args.apply_upgrades:
        mode = "upgrades_only"
    elif args.allow_reboot:
        mode = "reboot_only"

    total_mutations = sum(len(r["mutations"]) for r in reports)
    needs_input_hosts = [r["name"] for r in reports if r["needs_input"]]

    payload = {
        "mode": mode,
        "apply_upgrades": args.apply_upgrades,
        "allow_reboot": args.allow_reboot,
        "total_mutations": total_mutations,
        "needs_input": needs_input_hosts,
        "hosts": reports,
    }

    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    print(f"Mode: {mode} (mutations planned: {total_mutations}; planner only)")
    for r in reports:
        note_str = "; ".join(r["notes"]) if r["notes"] else "-"
        print(f"- {r['name']} ({r['os']}): {r['status']} | {note_str}")
        for m in r["mutations"]:
            reason = f" ({m['reason']})" if m.get("reason") else ""
            print(f"    plan [{m['action']}]{reason}: {m['command']}")
    if needs_input_hosts:
        print(f"Needs input: {', '.join(needs_input_hosts)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
