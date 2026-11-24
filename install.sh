#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [[ $EUID -ne 0 ]]; then
  cargo build --release --locked
  exec sudo "$0" "$@"
fi

pacman -S --needed --noconfirm rbw pinentry util-linux jq

if ! id agent-vault &>/dev/null; then
  useradd --system --home-dir /var/lib/agent-vault --create-home --shell /usr/bin/nologin agent-vault
fi
chmod 700 /var/lib/agent-vault

install -Dm755 target/release/agent-vaultd /usr/local/lib/agent-vault/agent-vaultd
rm -f /usr/local/lib/agent-vault/agent-vault.py
install -Dm755 agent-vault /usr/local/bin/agent-vault
install -d -m700 -o agent-vault -g agent-vault /etc/agent-vault
install -d -m700 -o agent-vault -g agent-vault /var/lib/agent-vault/pending

echo "d /run/agent-vault 0700 agent-vault agent-vault -" >/etc/tmpfiles.d/agent-vault.conf
systemd-tmpfiles --create /etc/tmpfiles.d/agent-vault.conf

install -Dm644 agent-vault.service /etc/systemd/system/agent-vault.service
systemctl daemon-reload
systemctl enable agent-vault

if [[ -s /etc/agent-vault/hark-token ]]; then
  systemctl restart agent-vault
  echo "Updated and restarted agent-vault."
else
  echo
  echo "Installed. Next steps:"
  echo "  agent-vault setup         # log in to Bitwarden as the vault user"
  echo "  agent-vault hark-token    # save the Hark token and start the broker"
  echo "  agent-vault unlock        # unlock the vault"
fi
