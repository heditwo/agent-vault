#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [[ $EUID -ne 0 ]]; then
  cargo build --release --locked
  commit=""
  [[ -z "$(git status --porcelain)" ]] && commit="$(git rev-parse HEAD)"
  exec sudo "$0" --commit "$commit"
fi
[[ "${1:-}" == --commit ]] && commit="${2:-}" || commit=""
repo_user="${SUDO_USER:?Run install.sh as your user, not as root}"

pacman -S --needed --noconfirm rbw pinentry util-linux jq git curl qrencode

for user in agent-vault agent-vault-build; do
  if ! id "$user" &>/dev/null; then
    useradd --system --home-dir "/var/lib/$user" --create-home --shell /usr/bin/nologin "$user"
  fi
  chmod 700 "/var/lib/$user"
done

install -Dm755 target/release/agent-vaultd /usr/local/lib/agent-vault/agent-vaultd
rm -f /usr/local/lib/agent-vault/agent-vault.py
install -Dm755 agent-vault /usr/local/bin/agent-vault
install -d -m700 -o agent-vault -g agent-vault /etc/agent-vault
install -d -m700 -o agent-vault -g agent-vault /var/lib/agent-vault/pending

install -Dm755 -o root -g root agent-vault-deploy /usr/local/sbin/agent-vault-deploy
github_repo="$(runuser -u "$repo_user" -- git -C "$PWD" remote get-url origin 2>/dev/null | sed -E 's#^(https://github.com/|git@github.com:)##; s#\.git$##')"
printf 'REPO=%q\nREPO_USER=%q\nGITHUB_REPO=%q\n' "$PWD" "$repo_user" "$github_repo" >/etc/agent-vault-deploy.conf
install -d -m700 /etc/agent-vault-deploy
chmod 644 /etc/agent-vault-deploy.conf
install -d -m700 /var/lib/agent-vault-deploy
if [[ -n "$commit" ]]; then
  echo "$commit" >/var/lib/agent-vault-deploy/installed-commit
else
  rm -f /var/lib/agent-vault-deploy/installed-commit
fi
rule="$(mktemp)"
echo "$repo_user ALL=(root) NOPASSWD: /usr/local/sbin/agent-vault-deploy \"\"" >"$rule"
visudo -cqf "$rule"
install -m440 -o root -g root "$rule" /etc/sudoers.d/agent-vault-deploy
rm -f "$rule"

echo "d /run/agent-vault 0700 agent-vault agent-vault -" >/etc/tmpfiles.d/agent-vault.conf
systemd-tmpfiles --create /etc/tmpfiles.d/agent-vault.conf

install -Dm644 agent-vault.service /etc/systemd/system/agent-vault.service
systemctl daemon-reload
systemctl enable agent-vault

if [[ -s /etc/agent-vault/hark-token ]]; then
  systemctl restart agent-vault
  echo "Updated and restarted agent-vault."
  echo "Pair the desktop app: agent-vault device add"
else
  echo
  echo "Installed. Next steps:"
  echo "  agent-vault setup         # log in to Bitwarden as the vault user"
  echo "  agent-vault hark-token    # save the Hark token and start the broker"
  echo "  agent-vault unlock        # unlock the vault"
fi
