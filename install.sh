#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || exec sudo "$0" "$@"
cd "$(dirname "$0")"

pacman -S --needed --noconfirm rbw pinentry util-linux

if ! id agent-vault &>/dev/null; then
  useradd --system --home-dir /var/lib/agent-vault --create-home --shell /usr/bin/nologin agent-vault
fi
chmod 700 /var/lib/agent-vault

install -Dm644 agent-vault.py /usr/local/lib/agent-vault/agent-vault.py
install -Dm755 agent-vault /usr/local/bin/agent-vault
install -d -m700 -o agent-vault -g agent-vault /etc/agent-vault

echo "d /run/agent-vault 0700 agent-vault agent-vault -" >/etc/tmpfiles.d/agent-vault.conf
systemd-tmpfiles --create /etc/tmpfiles.d/agent-vault.conf

install -Dm644 agent-vault.service /etc/systemd/system/agent-vault.service
systemctl daemon-reload
systemctl enable agent-vault

echo
echo "Installed. Next steps:"
echo "  agent-vault setup         # log in to Bitwarden as the vault user"
echo "  agent-vault hark-token    # save the Hark token and start the broker"
echo "  agent-vault unlock        # unlock the vault"
