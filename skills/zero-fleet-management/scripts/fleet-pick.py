#!/usr/bin/env python3
"""Config-driven, CI-aware fleet load-balancing picker for 00system Zero.

Reads host inventory from ~/.config/00system/fleet.json (or --config / ZEROSYSTEM_FLEET_CONFIG),
probes live load, available RAM, and active CI/VM processes in parallel, and picks the best
eligible host while keeping the hub responsive and CI runners unstarved.

Usage:
  fleet-pick.py                        # ranked table + recommended host (any OS)
  fleet-pick.py --linux                # Linux hosts only
  fleet-pick.py --macos                # macOS hosts only
  fleet-pick.py --best-only            # print only the chosen host name
  fleet-pick.py --json                 # print machine-readable JSON summary
  fleet-pick.py --config ./fleet.json  # use an explicit fleet config file
"""
import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
from pathlib import Path

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "00system" / "fleet.json"
DEFAULT_CI_PROCESSES = ["Runner.Worker", "qemu-system-x86", "gitlab-runner"]
DEFAULT_HUB_PENALTY = 0.25
SAFE_PROCESS_RE = re.compile(r"^[A-Za-z0-9._-]+$")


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

    hub_penalty = float(data.get("hub_penalty", DEFAULT_HUB_PENALTY))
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
            raise ValueError(f"Host '{name}' has invalid 'ssh' target (use null for local host or an SSH alias).")

        hosts.append({
            "name": name.strip(),
            "os": os_name,
            "ssh": ssh_target.strip() if isinstance(ssh_target, str) else None,
            "env_id": raw.get("env_id"),
            "cores": int(cores),
            "hub": bool(raw.get("hub", False)),
            "ci_host": bool(raw.get("ci_host", False)),
            "max_load": float(raw.get("max_load", round(cores * 0.75, 2))),
            "min_avail_gb": float(raw.get("min_avail_gb", 6.0)),
        })

    return {
        "hub_penalty": hub_penalty,
        "ci_processes": ci_processes,
        "hosts": hosts,
    }


def _build_ci_regex(ci_processes):
    if not ci_processes:
        return ""
    escaped = [re.escape(p) for p in ci_processes]
    return "^(" + "|".join(escaped) + ")$"


def probe_linux(ssh_target, ci_host, ci_processes, timeout_s):
    ci_regex = _build_ci_regex(ci_processes)
    ci_cmd = f"ps -eo comm= | grep -cE '{ci_regex}' || true" if (ci_host and ci_regex) else "echo 0"
    script = (
        "awk '{print $1}' /proc/loadavg; "
        "awk '/MemAvailable:/{printf \"%.1f\\n\", $2/1024/1024}' /proc/meminfo; "
        f"{ci_cmd}"
    )
    cmd = ["bash", "-c", script] if ssh_target is None else [
        "ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={timeout_s}", ssh_target, script
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s + 3)
    if res.returncode != 0:
        return {"reachable": False, "reason": "unreachable"}
    lines = [line.strip() for line in res.stdout.strip().splitlines() if line.strip()]
    if len(lines) < 2:
        return {"reachable": False, "reason": "malformed probe output"}
    load1 = float(lines[0])
    avail_gb = float(lines[1])
    ci_busy = int(lines[2]) if len(lines) > 2 else 0
    return {
        "reachable": True,
        "load1": load1,
        "avail_gb": avail_gb,
        "ci_busy": ci_busy if ci_host else 0,
    }


def probe_macos(ssh_target, timeout_s):
    script = (
        "psize=$(sysctl -n hw.pagesize); "
        "sysctl -n vm.loadavg | awk '{print $2}'; "
        "vm_stat | awk -v ps=\"$psize\" "
        "'/Pages free|Pages inactive|Pages speculative/{gsub(/\\./,\"\",$NF); s+=$NF} "
        "END{printf \"%.1f\\n\", s*ps/1024/1024/1024}'"
    )
    cmd = ["bash", "-c", script] if ssh_target is None else [
        "ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={timeout_s}", ssh_target, script
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s + 3)
    if res.returncode != 0:
        return {"reachable": False, "reason": "unreachable"}
    lines = [line.strip() for line in res.stdout.strip().splitlines() if line.strip()]
    if len(lines) < 2:
        return {"reachable": False, "reason": "malformed probe output"}
    return {
        "reachable": True,
        "load1": float(lines[0]),
        "avail_gb": float(lines[1]),
        "ci_busy": 0,
    }


def score_host(host, info, hub_penalty):
    out = dict(host)
    out.update(info)
    if not out.get("reachable"):
        out["eligible"] = False
        out["score"] = 999.0
        out["note"] = out.get("reason", "unreachable")
        return out

    load_ratio = out["load1"] / out["cores"]
    if out.get("ci_busy", 0) > 0:
        out["eligible"] = False
        out["score"] = round(100.0 + load_ratio, 3)
        out["note"] = f"CI active ({out['ci_busy']} jobs)"
    elif out["load1"] > out["max_load"]:
        out["eligible"] = False
        out["score"] = round(50.0 + load_ratio, 3)
        out["note"] = f"high load ({out['load1']:.1f})"
    elif out["avail_gb"] < out["min_avail_gb"]:
        out["eligible"] = False
        out["score"] = round(50.0 + load_ratio, 3)
        out["note"] = f"low RAM ({out['avail_gb']:.1f}G)"
    else:
        out["eligible"] = True
        penalty = hub_penalty if out.get("hub") else 0.0
        out["score"] = round(load_ratio + penalty, 3)
        out["note"] = "ready (hub)" if out.get("hub") else "ready"
    return out


def probe_host(host, ci_processes, hub_penalty, timeout_s, probe_overrides=None):
    if probe_overrides is not None and host["name"] in probe_overrides:
        info = dict(probe_overrides[host["name"]])
    else:
        try:
            if host["os"] == "linux":
                info = probe_linux(host["ssh"], host["ci_host"], ci_processes, timeout_s)
            else:
                info = probe_macos(host["ssh"], timeout_s)
        except Exception as exc:
            info = {"reachable": False, "reason": str(exc)}
    return score_host(host, info, hub_penalty)


def main(argv=None):
    ap = argparse.ArgumentParser(description="CI-aware fleet load-balancing picker for 00system Zero.")
    ap.add_argument("--config", default=os.environ.get("ZEROSYSTEM_FLEET_CONFIG", str(DEFAULT_CONFIG_PATH)),
                    help="Path to fleet.json (default: ~/.config/00system/fleet.json or ZEROSYSTEM_FLEET_CONFIG)")
    os_group = ap.add_mutually_exclusive_group()
    os_group.add_argument("--linux", action="store_true", help="Only consider Linux hosts")
    os_group.add_argument("--macos", action="store_true", help="Only consider macOS hosts")
    ap.add_argument("--best-only", action="store_true", help="Print only the chosen host name")
    ap.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    ap.add_argument("--timeout", type=int, default=2, help="SSH connect timeout in seconds (default: 2)")
    ap.add_argument("--probe-fixture", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    try:
        cfg = load_config(args.config)
    except Exception as exc:
        print(f"fleet-pick: {exc}", file=sys.stderr)
        return 1

    probe_overrides = None
    if args.probe_fixture:
        with Path(args.probe_fixture).open("r", encoding="utf-8") as f:
            probe_overrides = json.load(f)

    candidates = cfg["hosts"]
    if args.linux:
        candidates = [h for h in candidates if h["os"] == "linux"]
    elif args.macos:
        candidates = [h for h in candidates if h["os"] == "macos"]

    if not candidates:
        print("fleet-pick: no hosts match the requested OS filter.", file=sys.stderr)
        return 1

    max_workers = max(1, min(len(candidates), 16))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        results = list(pool.map(
            lambda h: probe_host(h, cfg["ci_processes"], cfg["hub_penalty"], args.timeout, probe_overrides),
            candidates,
        ))

    ranked = sorted(results, key=lambda r: (not r["eligible"], r["score"], r["name"]))
    eligible = [r for r in ranked if r["eligible"]]
    best = eligible[0] if eligible else None

    if args.best_only:
        if best is None:
            print("fleet-pick: no eligible host available.", file=sys.stderr)
            return 2
        print(best["name"])
        return 0

    if args.json:
        payload = {
            "recommended": best["name"] if best else None,
            "env_id": best["env_id"] if best else None,
            "eligible": best is not None,
            "hosts": ranked,
        }
        print(json.dumps(payload, indent=2))
        return 0 if best is not None else 2

    if best is not None:
        env_label = f" ({best['env_id']})" if best.get("env_id") else ""
        print(f"Recommended: {best['name']}{env_label} [{best['note']}]")
    else:
        print("Recommended: NONE (no eligible host available)")

    width = max(13, max(len(r["name"]) for r in ranked) + 1)
    print(f"{'HOST':<{width}} {'OS':6} {'LOAD1':>6} {'AVAIL_RAM':>10} {'STATUS'}")
    for r in ranked:
        if r.get("reachable"):
            print(f"{r['name']:<{width}} {r['os']:6} {r['load1']:6.2f} {r['avail_gb']:9.1f}G {r['note']}")
        else:
            print(f"{r['name']:<{width}} {r['os']:6} {'-':>6} {'-':>10} {r['note']}")

    return 0 if best is not None else 2


if __name__ == "__main__":
    sys.exit(main())
