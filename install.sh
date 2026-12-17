#!/usr/bin/env bash
# Builds and installs the broker. Run it again to install a changed version.
#
#   ./install.sh                 build and run the broker as your user
#   ./install.sh --binary PATH   install an executable instead of building it
#   ./install.sh --uninstall
#   Add --prefix DIR to put the files under DIR and print the service commands.
set -euo pipefail
caller="$PWD"
cd -- "$(dirname -- "$0")"
self="$PWD/$(basename -- "$0")"

PORT=8787

usage() {
  sed -n '4,7s/^# \{0,1\}//p' "$self" >&2
  exit 2
}

os="$(uname -s)"
uninstall=false prefix="" binary=""
while (($#)); do
  case "$1" in
    --uninstall) uninstall=true ;;
    --binary)
      binary="${2:?--binary needs a path}"
      [[ "$binary" == /* ]] || binary="$caller/$binary"
      shift ;;
    --prefix)
      prefix="${2:?--prefix needs a directory}"
      shift ;;
    *) usage ;;
  esac
  shift
done

fail() {
  echo "$*" >&2
  exit 1
}

need() {
  local missing="" name
  for name in "$@"; do
    command -v "$name" >/dev/null || missing+=" $name"
  done
  [[ -z "$missing" ]] || fail "Missing commands:$missing. Install them, then run install.sh again."
}

need_cargo() {
  command -v cargo >/dev/null ||
    fail "Missing command: cargo. Install Rust with your package manager or from https://rustup.rs, then run install.sh again."
}

# Replaces a file in one step, so that a running program never sees half a file.
put() { # source, target, mode
  mkdir -p "$(dirname "$2")"
  install -m "$3" "$1" "$2.new"
  mv -f -- "$2.new" "$2"
}

# A staged install must not change the running service.
run() {
  if [[ -n "$prefix" ]]; then
    printf 'Would run:'
    printf ' %q' "$@"
    echo
  else
    "$@"
  fi
}

# True when a program answers HTTP on the port. The broker has only /mcp, and it answers each other
# path with 404, which is enough here.
port_answers() {
  local code
  code="$(curl -s -o /dev/null --max-time 2 -w '%{http_code}' "http://127.0.0.1:$PORT/" 2>/dev/null || true)"
  [[ -n "$code" && "$code" != 000 ]]
}

# From the control socket. Empty when no broker answers. That is not a failure: at a first install
# there is none yet.
vault_state() {
  local said
  said="$("$bin_dir/agent-vaultd" status 2>/dev/null | head -n 1 || true)"
  case "$said" in
    "The vault is unlocked"*) echo unlocked ;;
    "The vault is locked"*) echo locked ;;
    "No Bitwarden account"*) echo logged_out ;;
  esac
}

# The broker answers on its control socket only when it is the one that this install started,
# and on the port only when it also has the port.
wait_for_broker() {
  for _ in $(seq 40); do
    sleep 0.5
    if "$bin_dir/agent-vaultd" status >/dev/null 2>&1 && port_answers; then
      return 0
    fi
  done
  if [[ "$os" == Darwin ]]; then
    fail "The broker did not start. See $log_file."
  fi
  fail "The broker did not start. See: journalctl --user -u agent-vault -n 30"
}

paths() {
  [[ "${HOME:-}" == /* ]] || fail "HOME is not an absolute path. Set it, then run install.sh again."
  if [[ -n "$prefix" ]]; then
    if [[ "$os" == Darwin ]]; then
      mkdir -p -- "$prefix"
      prefix="$(cd -P -- "$prefix" && pwd -P)"
    else
      prefix="$(realpath -m -- "$prefix")"
    fi
  fi
  [[ "$prefix" != / ]] || fail "--prefix / is the real install. Give another directory, or no --prefix."
  # The XDG specification tells programs to ignore a relative path, and so does the broker.
  config_home="${XDG_CONFIG_HOME:-}"
  [[ "$config_home" == /* ]] || config_home="$HOME/.config"
  state_home="${XDG_STATE_HOME:-}"
  [[ "$state_home" == /* ]] || state_home="$HOME/.local/state"
  bin_dir="$prefix$HOME/.local/bin"
  case "$os" in
    Linux)
      manager=systemd
      unit_file="$prefix$config_home/systemd/user/agent-vault.service"
      if [[ -z "$prefix" ]] && { [[ ! -d /run/systemd/system ]] || ! command -v systemctl >/dev/null; }; then
        manager=manual
      fi
      ;;
    Darwin)
      manager=launchd
      label=dev.heditwo.agent-vault
      domain="gui/$(id -u)"
      unit_file="$prefix$HOME/Library/LaunchAgents/$label.plist"
      log_file="$HOME/Library/Logs/agent-vault.log"
      ;;
    *) fail "Unsupported system: $os." ;;
  esac
}

# Builds into ./target, also when CARGO_TARGET_DIR or a cargo configuration file names another
# directory, and takes the path of the binary from cargo itself. An install must never copy an
# older binary that the build did not replace.
build() {
  local started messages line modified
  started="$(date +%s)"
  messages="$(env -u CARGO_TARGET_DIR -u CARGO_BUILD_TARGET_DIR -u CARGO_BUILD_TARGET \
    cargo build --release --locked --target-dir "$PWD/target" --message-format=json-render-diagnostics)"
  line="$(grep -F '"reason":"compiler-artifact"' <<<"$messages" | grep -F '"name":"agent-vaultd"' | tail -n 1 || true)"
  built="$(sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' <<<"$line")"
  [[ -n "$built" && -x "$built" ]] || fail "cargo did not report the agent-vaultd that it built. Nothing was installed."
  # A binary that cargo did not build again is current for this source ("fresh").
  if [[ "$line" != *'"fresh":true'* ]]; then
    if [[ "$os" == Darwin ]]; then
      modified="$(stat -f %m "$built")"
    else
      modified="$(stat -c %Y -- "$built")"
    fi
    ((modified >= started)) || fail "$built is older than this build. Nothing was installed."
  fi
}

install_agent() {
  local home_xml
  mkdir -p "$(dirname "$unit_file")" "$(dirname "$prefix$log_file")"
  (umask 077; touch "$prefix$log_file")
  chmod 600 "$prefix$log_file"
  # Escape first for XML text and then for the sed replacement.
  home_xml="$(printf '%s\n' "$HOME" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/[\\&|]/\\&/g')"
  sed "s|@HOME@|$home_xml|g" "$label.plist" > "$unit_file.new"
  chmod 644 "$unit_file.new"
  mv -f "$unit_file.new" "$unit_file"
}

bootout() {
  if [[ -n "$prefix" ]] || launchctl print "$domain/$label" >/dev/null 2>&1; then
    run launchctl bootout "$domain/$label"
  fi
}

start_systemd() {
  run systemctl --user daemon-reload
  run systemctl --user enable agent-vault
  run systemctl --user restart agent-vault
  # Without linger, systemd stops the broker when you log out and starts it only at login.
  local user
  user="$(id -un)"
  if [[ -z "$prefix" && "$(loginctl show-user "$user" -p Linger --value 2>/dev/null)" == yes ]]; then
    :
  elif ! run loginctl --no-ask-password enable-linger; then
    echo "WARNING: 'loginctl enable-linger' failed, so the broker runs only while you are logged in." >&2
    echo "  To run it also before login and after logout, run: sudo loginctl enable-linger $user" >&2
  fi
}

install_broker() {
  [[ $EUID -ne 0 ]] || fail "Run install.sh as your own user, not as root."
  paths
  need install realpath sed id
  [[ "$manager" == manual ]] || need curl
  if [[ -n "$binary" ]]; then
    [[ -f "$binary" && -x "$binary" ]] || fail "Not an executable file: $binary."
    built="$binary"
  else
    need_cargo
    need grep date stat env
  fi
  if [[ -z "$prefix" && "$manager" != manual ]]; then
    local active=false
    if [[ "$os" == Darwin ]]; then
      need launchctl
      launchctl print "$domain" >/dev/null 2>&1 || fail "Log in to the Mac, then run install.sh again."
      launchctl print "$domain/$label" >/dev/null 2>&1 && active=true
    else
      need systemctl loginctl
      systemctl --user show-environment >/dev/null 2>&1 ||
        fail "Cannot reach your systemd user manager ('systemctl --user'). Log in to a normal session, or run 'loginctl enable-linger' and log in again."
      systemctl --user --quiet is-active agent-vault && active=true
    fi
    if ! "$active" && port_answers; then
      fail "Another program answers on 127.0.0.1:$PORT. Stop it, then run install.sh again."
    fi
  fi

  [[ -n "$binary" ]] || build
  put "$built" "$bin_dir/agent-vaultd" 755
  put agent-vault "$bin_dir/agent-vault" 755
  case "$manager" in
    launchd) install_agent ;;
    systemd) put agent-vault.service "$unit_file" 644 ;;
  esac
  if [[ "$manager" == manual ]]; then
    echo "Installed $bin_dir/agent-vaultd and $bin_dir/agent-vault."
  else
    echo "Installed $bin_dir/agent-vaultd, $bin_dir/agent-vault and $unit_file."
  fi
  case ":$PATH:" in
    *":$HOME/.local/bin:"*)
      local found
      found="$(command -v agent-vault || true)"
      if [[ -n "$found" && "$found" != "$HOME/.local/bin/agent-vault" ]]; then
        echo "WARNING: The command 'agent-vault' runs $found, not $HOME/.local/bin/agent-vault. Remove $found, or put $HOME/.local/bin first in PATH." >&2
      fi
      ;;
    *) echo "WARNING: $HOME/.local/bin is not in PATH, so the command 'agent-vault' is not found. Add it to PATH in your shell profile." >&2 ;;
  esac

  if [[ "$manager" == manual ]]; then
    echo "No systemd service was installed. Stop any earlier broker, then run this command as your own user:"
    printf '  %q\n' "$bin_dir/agent-vaultd"
    echo "Keep it running and use 'agent-vault status' in another terminal."
    echo "For automatic starts, use this command in a user service for OpenRC or runit."
    return
  fi
  local before=""
  [[ -n "$prefix" ]] || before="$(vault_state)"
  if [[ "$os" == Darwin ]]; then
    bootout
    run launchctl bootstrap "$domain" "$unit_file"
    run launchctl kickstart -k "$domain/$label"
  else
    start_systemd
  fi

  if [[ -n "$prefix" ]]; then
    echo "Nothing was started (--prefix)."
    return
  fi
  wait_for_broker
  next_steps "$before" "$(vault_state)"
}

uninstall() {
  [[ $EUID -ne 0 ]] || fail "Run install.sh --uninstall as your own user, not as root."
  paths
  if [[ "$manager" == manual ]]; then
    echo "Stop the broker and remove any OpenRC or runit service that you added."
  elif [[ "$os" == Darwin ]]; then
    [[ -n "$prefix" ]] || need launchctl
    bootout
  elif [[ -z "$prefix" ]]; then
    systemctl --user disable --now agent-vault 2>/dev/null || true
  else
    run systemctl --user disable --now agent-vault
  fi
  rm -f -- "$bin_dir/agent-vaultd" "$bin_dir/agent-vault"
  if [[ "$manager" == manual ]]; then
    echo "Removed agent-vaultd and agent-vault."
  else
    rm -f -- "$unit_file"
    [[ "$manager" == systemd ]] && run systemctl --user daemon-reload
    echo "Removed the service, agent-vaultd and agent-vault."
  fi
  echo "Your data stays: the vault account, history, devices and pending changes in $state_home/agent-vault,"
  echo "and the GitHub token in $config_home/agent-vault. To delete them:"
  echo "  rm -rf $(printf '%q' "$state_home/agent-vault") $(printf '%q' "$config_home/agent-vault")"
}

next_steps() { # state before, state now
  echo
  case "$2" in
    logged_out)
      echo "The broker runs. Next steps:"
      echo "  agent-vault login               # bitwarden.com; add the URL of a server of your own"
      echo "  agent-vault device add iPhone   # pair the iPhone app (or a PC) that approves"
      echo "Then add the MCP server to OpenCode, in ~/.config/opencode/opencode.json:"
      echo '  "mcp": { "servers": { "vault": { "type": "remote", "url": "http://127.0.0.1:8787/mcp", "oauth": false, "codemode": true } } }'
      ;;
    locked)
      echo "The broker restarted. The vault keys are only in its memory, so the vault is locked now."
      [[ "$1" == unlocked ]] && echo "It was unlocked before the restart."
      echo "  agent-vault unlock"
      ;;
    *)
      echo "The broker runs. The vault is $2."
      ;;
  esac
}

if $uninstall; then
  [[ -z "$binary" ]] || usage
  uninstall
else
  install_broker
fi
