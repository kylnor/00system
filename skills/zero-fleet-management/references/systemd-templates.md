# Host Preparation & Systemd Templates

All templates below are opt-in. Show the owner the exact file path and contents before writing, save a backup if modifying an existing file, and verify after reload.

## 1. Concurrency Guardrails for `t3code.service`

Keep parallel test runners and builds spawned by T3 workers from saturating CPU/RAM or starving CI runners on the same host.

**Path (system unit):** `/etc/systemd/system/t3code.service.d/10-concurrency.conf`
(For a user unit, use `~/.config/systemd/user/t3code.service.d/10-concurrency.conf`.)

```ini
[Service]
# Cap parallel test/build workers spawned inside agent threads.
# Tune values to roughly half of the host's cores and keep CI headroom free.
Environment="VITEST_MAX_THREADS=4"
Environment="VITEST_MAX_WORKERS=4"
Environment="MAKEFLAGS=-j4"
Environment="NODE_OPTIONS=--max-old-space-size=4096"

# Optional systemd resource guardrails (adjust to host RAM/CPU; CPUQuota 100% = 1 core):
# CPUQuota=400%
# MemoryHigh=16G
# MemoryMax=20G
```

**Apply and verify:**

```bash
sudo mkdir -p /etc/systemd/system/t3code.service.d
# Write 10-concurrency.conf after owner confirmation
sudo systemctl daemon-reload
# Restart only when no active agent tasks are running:
sudo systemctl restart t3code.service
systemctl show t3code.service -p Environment -p ActiveState
```

**Rollback:**

```bash
sudo rm -f /etc/systemd/system/t3code.service.d/10-concurrency.conf
sudo systemctl daemon-reload
sudo systemctl restart t3code.service
```

---

## 2. Boot-Order Hardening: `docker.service` After `tailscaled.service`

Use this on Linux hosts where Docker containers publish ports bound to a Tailscale IP (for example, `100.64.0.10:8080:8080`). Without this drop-in, `docker.service` can start on boot before `tailscale0` has an IP, causing bind failures.

**Path:** `/etc/systemd/system/docker.service.d/10-wait-tailscale.conf`

```ini
[Unit]
After=tailscaled.service
Wants=tailscaled.service

[Service]
# Wait up to 30 seconds for tailscale0 to acquire an IPv4 address before starting Docker.
ExecStartPre=/bin/sh -c 'for i in $(seq 1 30); do tailscale ip -4 >/dev/null 2>&1 && exit 0; sleep 1; done; echo "tailscale IPv4 not ready after 30s" >&2; exit 0'
```

**Apply and verify:**

```bash
sudo mkdir -p /etc/systemd/system/docker.service.d
# Write 10-wait-tailscale.conf after owner confirmation
sudo systemctl daemon-reload
sudo systemd-analyze verify docker.service
systemctl cat docker.service | grep -A5 "10-wait-tailscale.conf"
```

**Rollback:**

```bash
sudo rm -f /etc/systemd/system/docker.service.d/10-wait-tailscale.conf
sudo systemctl daemon-reload
```

---

## 3. Headless Linux `t3 serve` + `tailscale serve` HTTPS Pairing

Expose a headless Linux worker (`builder-1`) to T3 Code on your hub or laptop privately over Tailscale HTTPS without opening public ports.

### Step A: Run `t3 serve` bound to loopback only

**Path (user unit):** `~/.config/systemd/user/t3code.service`

```ini
[Unit]
Description=T3 Code Headless Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%h/.local/bin/t3 serve --host 127.0.0.1 --port 3773
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
```

Enable lingering so the user service survives logout:

```bash
loginctl enable-linger "$USER"
systemctl --user daemon-reload
systemctl --user enable --now t3code.service
systemctl --user status t3code.service --no-pager
```

### Step B: Publish over private Tailscale HTTPS

```bash
sudo tailscale serve --bg http://127.0.0.1:3773
tailscale serve status
```

Confirm `tailscale serve status` shows tailnet-only HTTPS (`https://<host>.<tailnet>.ts.net`) forwarding to `http://127.0.0.1:3773` and does **not** say `(Funnel on)`.

### Step C: Pair in T3 Code

From T3 Code on your hub or workstation, call `t3_environment_link` with a short hint for the host (for example, `builder-1`) and complete the pairing prompt privately in T3 Code. Never paste pairing codes or auth tokens into chat.
