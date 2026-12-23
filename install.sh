#!/bin/sh
# Installs 00system on macOS or Linux, then starts setup.
#   curl -fsSL https://raw.githubusercontent.com/kylnor/00system/main/install.sh | sh
#   ... | sh -s -- --no-setup     install only (used by AI agents)
# Needs no administrator password. If Node.js is missing or too old, it downloads a private
# copy from nodejs.org, checks it against the published SHA-256, and leaves other Nodes alone.
set -eu

say() { printf '%s\n' "$*"; }
die() { printf '\n00system was not installed: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

fetch() {
  if have curl; then curl -fsSL "$1" -o "$2"
  elif have wget; then wget -qO "$2" "$1"
  else die 'curl or wget is needed to download files.'; fi
}

good_node() {
  "$1" -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>=24||(a===22&&b>=16)?0:1)' >/dev/null 2>&1
}

install_node() {
  case "$(uname -s)" in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    *) die "this installer supports macOS and Linux. On Windows use install.ps1." ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64) arch=x64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) die "there is no ready-made Node.js for this processor ($(uname -m)). Install Node.js 24, then run this again." ;;
  esac
  if [ "$os" = linux ] && [ -n "$(ls /lib/ld-musl-* 2>/dev/null || true)" ]; then
    die 'this Linux needs Node.js 24 from its own package manager. Install that, then run this again.'
  fi
  dist=https://nodejs.org/dist/latest-v24.x
  fetch "$dist/SHASUMS256.txt" "$tmp/sums" || die 'could not reach nodejs.org. Check your internet connection.'
  line=$(grep -E "  node-v24\.[0-9]+\.[0-9]+-$os-$arch\.tar\.gz\$" "$tmp/sums") || die 'nodejs.org has no Node.js 24 for this computer.'
  want=${line%% *}
  file=${line##* }
  say "Downloading Node.js (${file%.tar.gz})..."
  fetch "$dist/$file" "$tmp/node.tar.gz" || die 'the Node.js download failed. Run this again.'
  if have sha256sum; then got=$(sha256sum "$tmp/node.tar.gz"); else got=$(shasum -a 256 "$tmp/node.tar.gz"); fi
  [ "${got%% *}" = "$want" ] || die 'the Node.js download did not match its published checksum.'
  mkdir -p "$base"
  rm -rf "$base/node.new"
  mkdir "$base/node.new"
  tar -xzf "$tmp/node.tar.gz" -C "$base/node.new" --strip-components=1 || die 'the Node.js download could not be unpacked.'
  rm -rf "$base/node"
  mv "$base/node.new" "$base/node"
}

# Adds ~/.local/bin to the shell profile when the shell cannot find it yet.
add_to_path() {
  case ":$PATH:" in *":$bin:"*) return 0 ;; esac
  case "${SHELL:-}" in
    */fish) say "Add this folder to your PATH: $bin"; return 0 ;;
    */zsh) profile="${ZDOTDIR:-$HOME}/.zshrc" ;;
    */bash) if [ "$(uname -s)" = Darwin ]; then profile="$HOME/.bash_profile"; else profile="$HOME/.bashrc"; fi ;;
    *) profile="$HOME/.profile" ;;
  esac
  if ! grep -qs '# 00system$' "$profile"; then
    printf '\nexport PATH="$HOME/.local/bin:$PATH" # 00system\n' >> "$profile" ||
      say "Could not edit $profile. Add $bin to your PATH yourself."
  fi
  new_path=1
}

main() {
  setup=1
  for arg in "$@"; do
    case "$arg" in
      --no-setup) setup=0 ;;
      *) die "unknown option $arg" ;;
    esac
  done
  [ -n "${HOME:-}" ] || die 'HOME is not set.'
  if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ]; then die 'run this without sudo.'; fi

  package=${ZEROSYSTEM_PACKAGE:-00system@latest}
  base="$HOME/.local/share/00system"
  bin="$HOME/.local/bin"
  new_path=0
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' INT TERM

  say 'Installing 00system...'
  node=$(command -v node || true)
  npm=$(command -v npm || true)
  prefix=
  if [ -n "$node" ] && [ -n "$npm" ] && good_node "$node"; then
    prefix=$("$npm" prefix -g 2>/dev/null || true)
    if [ ! -w "$prefix/bin" ] || { [ -e "$prefix/lib/node_modules" ] && [ ! -w "$prefix/lib/node_modules" ]; }; then prefix=; fi
  elif good_node "$base/node/bin/node"; then
    node="$base/node/bin/node"; npm="$base/node/bin/npm"
  else
    install_node
    node="$base/node/bin/node"; npm="$base/node/bin/npm"
  fi

  # An earlier private install is updated in place, so there is never a second copy.
  if [ -e "$base/app/lib/node_modules/00system/index.js" ]; then prefix=; fi

  if [ -n "$prefix" ]; then
    app="$prefix/bin/00system"
  else
    # npm's own folder is missing or needs an administrator, so use a private one.
    prefix="$base/app"
    app="$bin/00system"
    mkdir -p "$prefix" "$bin"
  fi
  PATH="$(dirname "$node"):$PATH" "$npm" install --global --prefix "$prefix" --no-fund --no-audit --no-update-notifier --loglevel=error "$package" >/dev/null ||
    die 'npm could not install it. The message above says why.'
  if [ "$app" = "$bin/00system" ]; then
    if [ -e "$app" ] && ! grep -qs '^# 00system launcher$' "$app"; then die "$app already exists and is not ours."; fi
    printf '#!/bin/sh\n# 00system launcher\nexec "%s" "%s" "$@"\n' "$node" "$prefix/lib/node_modules/00system/index.js" > "$app"
    chmod +x "$app"
    add_to_path
  fi

  version=$("$app" --version) || die 'it was copied into place and will not start.'
  say "Installed 00system $version"
  say "Command: $app"
  if [ "$new_path" = 1 ]; then say 'Open a new terminal before typing 00system.'; fi
  if [ "$setup" = 0 ]; then return 0; fi
  if [ -t 0 ]; then "$app" setup
  elif [ -t 1 ] && (: </dev/tty) 2>/dev/null; then "$app" setup </dev/tty
  else say "Next, run: $app setup"; fi
}

# Everything runs from here, so a download cut short does nothing.
main "$@"
