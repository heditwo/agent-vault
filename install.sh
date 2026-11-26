#!/usr/bin/env bash
# Builds and installs the broker. Run it again to install a changed version.
#
#   ./install.sh                     single-user install: the broker runs as you, no root
#   ./install.sh --system            hardened install: the broker runs as the user agent-vault
#   ./install.sh [--system] --uninstall
#   ./install.sh --prefix DIR        single-user install into DIR: starts nothing, and prints
#                                    the systemctl commands in place of running them
set -euo pipefail
cd "$(dirname "$0")"

SYSTEM_UNIT=/etc/systemd/system/agent-vault.service
PORT=8787

usage() {
  sed -n '4,8s/^# \{0,1\}//p' "$0" >&2
  exit 2
}

system=false uninstall=false as_root=false prefix="" commit=""
while (($#)); do
  case "$1" in
    --system) system=true ;;
    --uninstall) uninstall=true ;;
    --prefix) prefix="$(realpath -m -- "${2:?--prefix needs a directory}")"; shift ;;
    # Internal: the root half of --system, started through sudo by the user half.
    --as-root) as_root=true ;;
    --commit) commit="${2:-}"; shift ;;
    *) usage ;;
  esac
  shift
done
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || commit=""
if $system && [[ -n "$prefix" ]]; then
  echo "--prefix is only for the single-user install." >&2
  exit 2
fi

fail() {
  echo "$*" >&2
  exit 1
}

need() {
  local missing=() name
  for name in "$@"; do
    command -v "$name" >/dev/null || missing+=("$name")
  done
  ((${#missing[@]} == 0)) || fail "Missing commands: ${missing[*]}. Install them, then run install.sh again."
}

need_cargo() {
  command -v cargo >/dev/null ||
    fail "Missing command: cargo. Install Rust with your package manager or from https://rustup.rs, then run install.sh again."
}

# Replaces a file in one step, so that a running program never sees half a file.
put() { # source, target, mode
  install -D -m "$3" -- "$1" "$2.new"
  mv -f -- "$2.new" "$2"
}

# With --prefix, systemctl and loginctl are shown and not run.
run() {
  if [[ -n "$prefix" ]]; then
    printf 'Would run:'
    printf ' %q' "$@"
    echo
  else
    "$@"
  fi
}

health() {
  curl -fsS --max-time 2 "http://127.0.0.1:$PORT/health" 2>/dev/null
}

vault_state() {
  health | sed -nE 's/.*"state":"([a-z_]+)".*/\1/p'
}

# The broker answers on its control socket only when it is the one that this install started,
# and on /health only when it also has the port.
wait_for_broker() { # log command, status command...
  local log="$1"
  shift
  for _ in $(seq 40); do
    sleep 0.5
    if "$@" status >/dev/null 2>&1 && health >/dev/null; then
      return 0
    fi
  done
  fail "The broker did not start. See: $log"
}

# --- Single-user install ------------------------------------------------------------------

user_paths() {
  config_home="${XDG_CONFIG_HOME:-$HOME/.config}"
  state_home="${XDG_STATE_HOME:-$HOME/.local/state}"
  bin_dir="$prefix$HOME/.local/bin"
  unit_file="$prefix$config_home/systemd/user/agent-vault.service"
}

user_install() {
  [[ $EUID -ne 0 ]] || fail "Run install.sh as your own user, not as root. For the hardened install, run: ./install.sh --system"
  user_paths
  need_cargo
  need install realpath curl sed
  if [[ -z "$prefix" ]]; then
    need systemctl loginctl
    [[ ! -e "$SYSTEM_UNIT" ]] ||
      fail "The hardened install is on this machine ($SYSTEM_UNIT). Upgrade it with './install.sh --system', or remove it first with './install.sh --system --uninstall'."
    systemctl --user show-environment >/dev/null 2>&1 ||
      fail "Cannot reach your systemd user manager ('systemctl --user'). Log in to a normal session, or run 'loginctl enable-linger' and log in again."
    if ! systemctl --user --quiet is-active agent-vault && health >/dev/null; then
      fail "Another program answers on 127.0.0.1:$PORT. Stop it, then run install.sh again."
    fi
  fi

  cargo build --release --locked
  put target/release/agent-vaultd "$bin_dir/agent-vaultd" 755
  put agent-vault "$bin_dir/agent-vault" 755
  put packaging/agent-vault.user.service "$unit_file" 644
  echo "Installed $bin_dir/agent-vaultd, $bin_dir/agent-vault and $unit_file."
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) echo "WARNING: $HOME/.local/bin is not in PATH, so the command 'agent-vault' is not found. Add it to PATH in your shell profile." >&2 ;;
  esac

  local before=""
  [[ -n "$prefix" ]] || before="$(vault_state)"
  run systemctl --user daemon-reload
  run systemctl --user enable agent-vault
  run systemctl --user restart agent-vault
  # Without linger, systemd stops the broker when you log out and starts it only at login.
  if [[ -z "$prefix" && "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" == yes ]]; then
    :
  elif ! run loginctl --no-ask-password enable-linger; then
    echo "WARNING: 'loginctl enable-linger' failed, so the broker runs only while you are logged in." >&2
    echo "  To run it also before login and after logout, run: sudo loginctl enable-linger $USER" >&2
  fi

  if [[ -n "$prefix" ]]; then
    echo "Nothing was started (--prefix)."
    return
  fi
  wait_for_broker "journalctl --user -u agent-vault -n 30" "$bin_dir/agent-vaultd"
  next_steps "$before" "$(vault_state)" "agent-vault"
}

user_uninstall() {
  user_paths
  if [[ -z "$prefix" ]]; then
    systemctl --user disable --now agent-vault 2>/dev/null || true
  else
    run systemctl --user disable --now agent-vault
  fi
  rm -f -- "$unit_file" "$bin_dir/agent-vaultd" "$bin_dir/agent-vault"
  run systemctl --user daemon-reload
  echo "Removed the service, agent-vaultd and agent-vault."
  echo "Your data stays: the vault account, history, devices and pending changes in $state_home/agent-vault,"
  echo "and the Hark token in $config_home/agent-vault. To delete them:"
  echo "  rm -rf $(printf '%q' "$state_home/agent-vault") $(printf '%q' "$config_home/agent-vault")"
}

next_steps() { # state before, state now, command
  echo
  case "$2" in
    logged_out)
      echo "The broker runs. Next steps:"
      echo "  $3 login               # bitwarden.com; add the URL of a server of your own"
      echo "  $3 hark-token          # approvals on your iPhone"
      echo "Then add the MCP server to OpenCode, in ~/.config/opencode/opencode.json:"
      echo '  "mcp": { "servers": { "vault": { "type": "remote", "url": "http://127.0.0.1:8787/mcp", "oauth": false, "codemode": true } } }'
      ;;
    locked)
      echo "The broker restarted. The vault keys are only in its memory, so the vault is locked now."
      [[ "$1" == unlocked ]] && echo "It was unlocked before the restart."
      echo "  $3 unlock"
      ;;
    *)
      echo "The broker runs. The vault is $2."
      ;;
  esac
}

# --- Hardened install ---------------------------------------------------------------------

system_install_as_user() {
  [[ $EUID -ne 0 ]] || fail "Run install.sh as your own user, not as root. It uses sudo for the steps that need root."
  need_cargo
  need sudo git
  [[ ! -e "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/agent-vault.service" ]] ||
    fail "The single-user install is on this machine. Remove it first with './install.sh --uninstall'."
  cargo build --release --locked
  [[ -n "$(git status --porcelain)" ]] || commit="$(git rev-parse HEAD)"
  exec sudo "$0" --system --as-root --commit "$commit"
}

system_packages() {
  # Arch Linux: install what the deploy script needs. Elsewhere: only check.
  if command -v pacman >/dev/null; then
    pacman -S --needed --noconfirm util-linux jq git curl libarchive sudo
  fi
  command -v bsdtar >/dev/null ||
    fail "Missing command: bsdtar (package libarchive, or libarchive-tools on Debian and Ubuntu)."
  need useradd runuser flock pkill jq git curl visudo systemd-tmpfiles systemctl systemd-run sha256sum timeout
}

system_install() {
  local repo_user="${SUDO_USER:?Run install.sh --system as your user, not as root}"
  system_packages

  local nologin
  nologin="$(command -v nologin || echo /usr/sbin/nologin)"
  for user in agent-vault agent-vault-build; do
    if ! id "$user" &>/dev/null; then
      useradd --system --home-dir "/var/lib/$user" --create-home --shell "$nologin" "$user"
    fi
  done
  chmod 700 /var/lib/agent-vault
  # Root owns the build user's home, and each deploy builds in a new directory inside it. An
  # older install left a build cache there that a build could change, so it goes away.
  chown root:root /var/lib/agent-vault-build
  chmod 711 /var/lib/agent-vault-build
  find /var/lib/agent-vault-build -mindepth 1 -maxdepth 1 -exec rm -rf --one-file-system -- {} +

  install -d -m755 -o root -g root /usr/local/lib/agent-vault
  install -m755 -o root -g root target/release/agent-vaultd /usr/local/lib/agent-vault/agent-vaultd.new
  mv -f /usr/local/lib/agent-vault/agent-vaultd.new /usr/local/lib/agent-vault/agent-vaultd
  install -m755 -o root -g root agent-vault /usr/local/bin/agent-vault.new
  mv -f /usr/local/bin/agent-vault.new /usr/local/bin/agent-vault
  install -d -m700 -o agent-vault -g agent-vault /etc/agent-vault
  install -d -m700 -o agent-vault -g agent-vault /var/lib/agent-vault/pending

  install -m755 -o root -g root agent-vault-deploy /usr/local/sbin/agent-vault-deploy.new
  mv -f /usr/local/sbin/agent-vault-deploy.new /usr/local/sbin/agent-vault-deploy
  local github_repo
  github_repo="$(runuser -u "$repo_user" -- git -C "$PWD" remote get-url origin 2>/dev/null | sed -E 's#^(https://github.com/|git@github.com:)##; s#\.git$##')"
  [[ "$github_repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || github_repo=""
  printf 'REPO=%q\nREPO_USER=%q\nGITHUB_REPO=%q\n' "$PWD" "$repo_user" "$github_repo" >/etc/agent-vault-deploy.conf
  chown root:root /etc/agent-vault-deploy.conf
  chmod 644 /etc/agent-vault-deploy.conf
  install -d -m700 -o root -g root /etc/agent-vault-deploy
  install -d -m700 -o root -g root /var/lib/agent-vault-deploy
  if [[ -n "$commit" ]]; then
    echo "$commit" >/var/lib/agent-vault-deploy/installed-commit
  else
    rm -f /var/lib/agent-vault-deploy/installed-commit
  fi
  local rule
  rule="$(mktemp)"
  echo "$repo_user ALL=(root) NOPASSWD: /usr/local/sbin/agent-vault-deploy \"\"" >"$rule"
  visudo -cqf "$rule"
  install -m440 -o root -g root "$rule" /etc/sudoers.d/agent-vault-deploy
  rm -f "$rule"

  echo "d /run/agent-vault 0700 agent-vault agent-vault -" >/etc/tmpfiles.d/agent-vault.conf
  systemd-tmpfiles --create /etc/tmpfiles.d/agent-vault.conf

  local before
  before="$(vault_state)"
  install -m644 -o root -g root packaging/agent-vault.system.service "$SYSTEM_UNIT"
  systemctl daemon-reload
  systemctl enable agent-vault
  systemctl restart agent-vault
  wait_for_broker "journalctl -u agent-vault -n 30" runuser -u agent-vault -- \
    env AGENT_VAULT_CONTROL_SOCKET=/run/agent-vault/control.sock /usr/local/lib/agent-vault/agent-vaultd
  if [[ -d /var/lib/agent-vault/.local/share/rbw ]]; then
    echo "The broker no longer uses rbw. Log in again with 'agent-vault login'. Then you can delete the old rbw files:"
    echo "  sudo rm -rf /var/lib/agent-vault/.config/rbw /var/lib/agent-vault/.local/share/rbw /var/lib/agent-vault/.cache/rbw"
  fi
  next_steps "$before" "$(vault_state)" "agent-vault"
}

system_uninstall() {
  systemctl disable --now agent-vault 2>/dev/null || true
  rm -f "$SYSTEM_UNIT" /etc/tmpfiles.d/agent-vault.conf /etc/sudoers.d/agent-vault-deploy /etc/agent-vault-deploy.conf \
    /usr/local/bin/agent-vault /usr/local/sbin/agent-vault-deploy
  rm -rf /usr/local/lib/agent-vault
  systemctl daemon-reload
  echo "Removed the service, the broker, agent-vault and agent-vault-deploy."
  echo "The data stays: /var/lib/agent-vault (account, history, devices, pending changes), /etc/agent-vault (Hark token),"
  echo "/etc/agent-vault-deploy (GitHub token) and /var/lib/agent-vault-deploy. The users agent-vault and agent-vault-build stay. To delete them:"
  echo "  sudo rm -rf /var/lib/agent-vault /etc/agent-vault /etc/agent-vault-deploy /var/lib/agent-vault-deploy /var/lib/agent-vault-build"
  echo "  sudo userdel agent-vault; sudo userdel agent-vault-build"
}

if ! $system; then
  if $uninstall; then user_uninstall; else user_install; fi
elif ! $as_root; then
  if $uninstall; then
    [[ $EUID -eq 0 ]] || exec sudo "$0" --system --uninstall --as-root
    system_uninstall
  else
    system_install_as_user
  fi
else
  [[ $EUID -eq 0 ]] || fail "--as-root is for install.sh itself."
  if $uninstall; then system_uninstall; else system_install; fi
fi
