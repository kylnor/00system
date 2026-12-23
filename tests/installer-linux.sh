#!/bin/bash
# Runs install.sh as an ordinary user on a disposable machine that has no Node.js.
#   npm pack && docker run --rm -v "$PWD:/src:ro" debian:stable-slim bash /src/tests/installer-linux.sh
set -euo pipefail
apt-get update -qq && apt-get install -qq -y curl ca-certificates >/dev/null 2>&1
useradd -m -s /bin/bash ann
cp /src/00system-*.tgz /tmp/00system.tgz && chmod 644 /tmp/00system.tgz
cat > /tmp/run.sh <<'T'
set -euo pipefail
export SHELL=/bin/bash ZEROSYSTEM_PACKAGE=/tmp/00system.tgz
! command -v node
mkdir -p ~/.claude ~/.codex
# A script cut short, or a Node.js download that is not the published one, installs nothing.
head -c "$(($(wc -c < /src/install.sh) - 20))" /src/install.sh | sh -s -- --no-setup 2>/dev/null || true
[ ! -e ~/.local ]
mkdir ~/bad
cat > ~/bad/curl <<'C'
#!/bin/sh
case "$*" in *.tar.gz*) for out; do :; done; echo tampered > "$out" ;; *) exec /usr/bin/curl "$@" ;; esac
C
chmod +x ~/bad/curl
if PATH="$HOME/bad:$PATH" sh /src/install.sh --no-setup 2> /tmp/bad; then exit 1; fi
grep -q 'did not match its published checksum' /tmp/bad
[ ! -e ~/.local ]
sh < /src/install.sh -s -- --no-setup | tee /tmp/out
app=$(sed -n 's/^Command: //p' /tmp/out)
[ "$app" = "$HOME/.local/bin/00system" ]
"$app" setup --name "Ann O'Neil" --capture --json --no-schedule | tee /tmp/setup.json
grep -q '"state":"completed"' /tmp/setup.json
"$app" fix
# A new terminal finds the command, and a second run changes nothing it should not.
bash -ic 'command -v 00system' 2>/dev/null
before=$(cksum < ~/.bashrc)
sh /src/install.sh </dev/null | tee /tmp/out2
grep -q '^Next, run: ' /tmp/out2
! grep -q 'Downloading' /tmp/out2
[ "$before" = "$(cksum < ~/.bashrc)" ]
"$app" fix
# Another usable Node.js that appears later does not cause a second copy.
mkdir -p ~/other && cp -a ~/.local/share/00system/node/. ~/other/
PATH="$HOME/other/bin:$PATH" sh /src/install.sh --no-setup | grep -Fx "Command: $app"
[ ! -e ~/other/lib/node_modules/00system ]
if sh /src/install.sh --nonsense 2>/dev/null; then exit 1; fi
echo INSTALLER_OK
T
su - ann -c 'bash /tmp/run.sh'
