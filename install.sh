#!/usr/bin/env bash
# Builds the broker as your user, then installs it and its service as root. Run it again to
# install a changed version: the vault stays unlocked.
set -euo pipefail
cd "$(dirname "$0")"

if [[ $EUID -ne 0 ]]; then
  cargo build --release --locked
  commit=""
  [[ -z "$(git status --porcelain)" ]] && commit="$(git rev-parse HEAD)"
  exec sudo "$0" --commit "$commit"
fi
[[ "${1:-}" == --commit ]] && commit="${2:-}" || commit=""
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || commit=""
repo_user="${SUDO_USER:?Run install.sh as your user, not as root}"

pacman -S --needed --noconfirm rbw pinentry util-linux jq git curl qrencode libarchive

for user in agent-vault agent-vault-build; do
  if ! id "$user" &>/dev/null; then
    useradd --system --home-dir "/var/lib/$user" --create-home --shell /usr/bin/nologin "$user"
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
rm -f /usr/local/lib/agent-vault/agent-vault.py
install -Dm755 -o root -g root agent-vault /usr/local/bin/agent-vault
install -d -m700 -o agent-vault -g agent-vault /etc/agent-vault
install -d -m700 -o agent-vault -g agent-vault /var/lib/agent-vault/pending

install -Dm755 -o root -g root agent-vault-deploy /usr/local/sbin/agent-vault-deploy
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
rule="$(mktemp)"
echo "$repo_user ALL=(root) NOPASSWD: /usr/local/sbin/agent-vault-deploy \"\"" >"$rule"
visudo -cqf "$rule"
install -m440 -o root -g root "$rule" /etc/sudoers.d/agent-vault-deploy
rm -f "$rule"

echo "d /run/agent-vault 0700 agent-vault agent-vault -" >/etc/tmpfiles.d/agent-vault.conf
systemd-tmpfiles --create /etc/tmpfiles.d/agent-vault.conf

install -Dm644 -o root -g root agent-vault.service /etc/systemd/system/agent-vault.service
systemctl daemon-reload
systemctl enable agent-vault

if [[ -s /etc/agent-vault/hark-token ]]; then
  systemctl restart agent-vault
  healthy=false
  for _ in $(seq 20); do
    sleep 0.5
    if curl -fsS --max-time 2 http://127.0.0.1:8787/health >/dev/null 2>&1; then
      healthy=true
      break
    fi
  done
  if ! $healthy; then
    echo "The broker did not start. See: journalctl -u agent-vault -n 30" >&2
    exit 1
  fi
  echo "Updated and restarted agent-vault."
  echo "Pair the desktop app: agent-vault device add"
else
  echo
  echo "Installed. Next steps:"
  echo "  agent-vault setup         # log in to Bitwarden as the vault user"
  echo "  agent-vault hark-token    # save the Hark token and start the broker"
  echo "  agent-vault unlock        # unlock the vault"
fi
