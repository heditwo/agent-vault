# agent-vault

A local password broker for AI agents. An agent asks for a password, you approve or deny on your iPhone (Hark Live Activity) or on a paired desktop, and the broker gives the password only after you approve.

The broker holds your Bitwarden vault itself. It logs in to the Bitwarden server, keeps an encrypted copy of the items, and keeps the keys only in its memory. There is no other program that holds the vault.

```mermaid
sequenceDiagram
    participant A as Agent (code mode)
    participant B as agent-vaultd (holds the vault keys)
    participant H as Hark (iPhone) or paired desktop
    participant P as Browser page
    A->>B: POST /secret {url, reason}
    B->>B: Find the item in the encrypted copy and decrypt it in memory
    B->>H: Approval prompt
    H-->>B: Approve
    B-->>A: {username, password}
    A->>P: browse.fill (the model does not see the values)
```

## Source

| Path | Contents |
| --- | --- |
| `src/` | The broker (`agent-vaultd`): Rust, axum, one thread. It also has the subcommands `login`, `unlock`, `lock`, `status` and `sync`. |
| `crates/protocol` | The protocol between the broker and the desktop app. |
| `desktop/` | The desktop app (Rune). |
| `tests/` | Tests that run the real broker against a real Vaultwarden server, and the real deploy script. See "Tests". |
| `agent-vault` | The command that you use. It starts `agent-vaultd` as you, or as the vault user of the hardened install. |
| `install.sh` | Builds the broker and installs it. See "Install". |
| `packaging/agent-vault.user.service` | The systemd user service of the single-user install. |
| `packaging/agent-vault.system.service` | The systemd service of the hardened install. It runs as the user `agent-vault`, in a sandbox. |
| `agent-vault-deploy` | Hardened install only: builds and installs a new broker after a phone approval. |
| `.github/workflows` | `desktop.yml` builds `agent-vault.exe` on Windows. `broker.yml` runs the checks. |

The broker's modules:

| Module | Contents |
| --- | --- |
| `http`, `mcp`, `deploy` | The ways in for programs: the HTTP API, the MCP tools, the deploy socket. |
| `control`, `cli` | Your way in: the control socket, and the subcommands that use it. The master password goes only here. |
| `secrets`, `writes` | The requests: read an item, change a password or save a new login. |
| `approvals`, `prompt` | Who may get what, and the text that you decide from. |
| `vault/` | The Bitwarden vault, on rbw's library: `store` (the files), `server` (the Bitwarden server), `items` (keys and decryption), `limit` (the limit on wrong master passwords). |
| `hark`, `devices` | The phone and the paired desktops. |
| `history`, `log`, `files`, `site`, `reply`, `config`, `app` | Shared parts. |

The desktop app's modules:

| Module | Contents |
| --- | --- |
| `net` | The connection to the broker, and the commands that it runs. |
| `shell` | The tray, the corner card, the notifications, the hotkey. |
| `state`, `ui` | What the window shows, and how. |
| `install`, `settings` | The install in `%LocalAppData%`, updates, and the saved settings. |

## Why it is safe enough

There are two installs:

- The single-user install (the default). The broker runs as you. You need no root, and no other user.
- The hardened install (`install.sh --system`). The broker runs as the system user `agent-vault`, and your agents run as you.

The single-user install is the default because the separate user is too much setup for most people. It protects less. Read "What the single-user install does not protect" before you select it.

### In both installs

- The vault keys are only in the broker's memory. Other processes of the same user cannot read that memory: the broker sets `PR_SET_DUMPABLE=0`, so `/proc/PID/mem`, ptrace, gdb and core dumps are refused. A test checks `/proc/PID/mem`.
- No file is enough to read the vault. The files on disk have the items as Bitwarden encrypts them, and the vault key encrypted with a key that only the master password gives. No file has the master password, a key that is not encrypted, or a decrypted item. A test checks this.
- The master password goes only to the control socket (mode 0600, in a directory with mode 0700). It never goes to the HTTP API, an argument, or an environment variable.
- After 5 wrong master passwords, each attempt must wait: 30 seconds, then twice as long each time, to a maximum of 10 minutes. The terminal and the paired desktops share this limit.
- An agent has no other program to ask for a password. There is no `rbw-agent`, and the broker gives nothing without an approval.
- Only a person can answer a Hark prompt. On a desktop, only a paired device can approve. The HTTP API and the MCP tools have no way to approve.
- Each prompt starts with the agent that asks, for example `[diamondcatz …4f2a]`: the project folder and the end of the OpenCode session ID.
- An approval is for one agent session, one site, and one vault item. Another session must ask again. A password change can be confirmed only by the session that started it.
- An approval lasts:
  - Logins and identities: 15 minutes.
  - Cards: one use. You must approve each payment.
- A locked vault gives nothing, and the broker does not send a prompt. An approval from before the lock does not help.
- For logins, the broker returns an item only if one of its saved websites is the requested site or a parent domain of it. An item for `github.com` matches `gist.github.com`. An item for `gist.github.com` does not match `github.com`.
- For identities, the broker gives only the name, email, phone, and address. It never gives the SSN, passport number, or license number.
- The phone prompt shows only the last 4 digits of a card.
- The broker can change a login's password or save a new login, after you approve. The broker makes the password, not the agent. It saves to Bitwarden only after the agent confirms that the site accepted it. The API has no way to delete items.
- The broker does not accept requests from web pages (`Origin` header) or requests with a foreign `Host` header.
- A prompt always shows the owner of the site, the item, and the reason. Each part has its own length limit, so a long value from the agent cannot push another part out of the prompt. A long site name is cut at its start, because its end says who owns it.
- If a login has a one-time code (TOTP), the prompt says "and its one-time code": the approval also covers the code for its 15 minutes.
- Text from an agent cannot hold line breaks or control characters where it is shown or saved.
- The files that the broker writes (history, pending changes, devices, its key, the vault files) have mode 0600.

### Only in the hardened install

- A program that runs as you cannot read or change the broker's files, its program, or its Hark token.
- It cannot replace `agent-vaultd` or `agent-vault`: root owns them.
- It cannot pair its own device, because it cannot write `devices.json`.
- It cannot replace the desktop build that paired apps download.
- It cannot use the saved Bitwarden refresh token.
- The service runs in a systemd sandbox: no capabilities, a read-only system, no access to `/home`, and only its own directories to write to.
- New versions come through the deploy from the phone (see "Deploy from the phone"). The build runs as a third user, in a sandbox.

### What the single-user install does not protect

In the single-user install, the broker's files and program belong to you. So every program that runs as you, an AI agent too, can change them. An agent that sets out to attack the machine can:

- Replace `agent-vaultd` or the `agent-vault` script, or put a false one earlier in `PATH`. It then gets the master password at the next unlock.
- Edit `devices.json` to pair a device of its own, and then approve its own requests.
- Replace the desktop build in the data directory. Paired apps download it, and with automatic updates on, they install it and run it.
- Read the Bitwarden refresh token in `session.json`, and with it change or delete vault items. It cannot read them: the items stay encrypted.
- Read the Hark token. With it, it can send prompts to your phone. It cannot answer them.

Such an agent can also read your SSH keys, your cloud credentials and your browser profiles, with or without agent-vault. So the single-user install protects you from an agent that is tricked or careless, not from one that attacks. If you want the stronger separation, use the hardened install.

## Limits

- The broker is tested against Vaultwarden. It is not tested yet against Bitwarden's own cloud (bitwarden.com, bitwarden.eu).
- Two-step login works with an authenticator app or with email codes. Other methods (security keys, Duo, YubiKey OTP) do not work. Turn on an authenticator app or email codes for the account.
- The vault locks each time the broker stops: after an upgrade, a deploy, a crash, or a reboot. Run `agent-vault unlock` again.
- The session ID comes from the agent. It keeps different sessions apart, but a hostile local process can send the ID of another session. Through the HTTP API, all requests share one scope.
- Cards and identities have no saved website. The site in the request is what the agent says. The broker cannot make sure that the agent uses the card on that site. Approve only payments that you expect.
- After the agent has the password, the agent controls where it goes. Approve only requests that you expect.
- In the hardened install: if an agent can use `sudo` without a password, the separation does not protect you.
- The Windows build on GitHub keeps the compiled dependencies in a cache. A build on `main` writes the cache and a later build reads it, so code in one commit can change the app that a later commit builds, also after that commit is removed. Without the cache a build takes 21 minutes. The broker build on this machine has no such cache.

## Requirements

- Linux with systemd.
- `cargo` (Rust), to build the broker. Get it from your package manager or from <https://rustup.rs>.
- `curl`, for the install and for `agent-vault revoke` and `lock`.
- `jq` and `column` (util-linux), for `agent-vault history` and for the Hark sign-in.
- `npx` (Node.js), for the Hark sign-in in the browser. Not necessary with `agent-vault hark-token --paste`.
- A Bitwarden account, on bitwarden.com or on a server of your own (Vaultwarden).
- The Hark app on an iPhone, or the desktop app on a Windows PC, to approve.
- The hardened install also needs `sudo`, `git`, `jq`, `bsdtar` (libarchive) and `util-linux`. On Arch Linux, the script installs them with `pacman`. On other systems, it tells you which ones are missing.

## Install

### Single-user install

1. Build and install the broker. Do not use `sudo`:

   ```sh
   ./install.sh
   ```

   The script builds `target/release/agent-vaultd`, installs it and `agent-vault` in `~/.local/bin`, and starts the systemd user service `agent-vault`. It tells you if `~/.local/bin` is not in `PATH`.

   The script also runs `loginctl enable-linger`, so that the broker runs before you log in and after you log out. On most systems your user can do this without root. If it fails, the script shows the command to run as root, and continues. Without linger, the broker runs only while you are logged in.

2. Log in to Bitwarden:

   ```sh
   agent-vault login                              # bitwarden.com
   agent-vault login https://vault.example.com    # a server of your own, for example Vaultwarden
   ```

   It asks for your email address and master password, and for a two-step login code if the account has one. Then the vault is unlocked.

   On bitwarden.com, the server must know the device before the first login. Then `agent-vault login` asks one time for your personal API key (web vault: Settings > Security > Keys > View API key), and registers the device. The broker does not save the key. After the login, you can rotate the key in the web vault. The registered device continues to work.

3. Create the Hark token for the broker:

   ```sh
   agent-vault hark-token
   ```

   This needs `npx` (Node.js). It opens hark.fyi in your browser. Sign in and approve the connection "Agent Vault". It asks only for `notifications:send`, `interactions:create` and `interactions:read`, and it expires after 90 days. The token goes to `~/.config/agent-vault/hark-token` (mode 0600). If you have no browser on that machine, `agent-vault hark-token --paste` reads a token that you paste.

   Use this token, not your normal `harkctl auth login` token: it has fewer permissions, and you can revoke it alone. In the single-user install, agents can read both tokens.

   Hark does not let a program make or renew its own token. The broker checks the token every day, and sends a notification 7 days before it expires. To renew the token, run `agent-vault hark-token` again. To revoke it, remove "Agent Vault" from the Services list in the Hark dashboard.

4. Add the MCP server to OpenCode. See "MCP server".

The broker starts also without a Hark token and without a Bitwarden account. Then it answers `/health`, and `agent-vault login` works.

### Hardened install

```sh
./install.sh --system
```

Run it as your user. The script builds the broker as you, then uses `sudo` for the rest:

- It makes the system users `agent-vault` (the broker) and `agent-vault-build` (the deploy builds).
- It installs `agent-vaultd` in `/usr/local/lib/agent-vault`, `agent-vault` in `/usr/local/bin`, and `agent-vault-deploy` in `/usr/local/sbin`.
- The broker's files go in `/var/lib/agent-vault`, the Hark token in `/etc/agent-vault/hark-token`, and the sockets in `/run/agent-vault`. The service sets these paths.
- It adds a sudo rule that lets your user run `agent-vault-deploy` without a password, with no arguments.

Then do steps 2 to 4 of the single-user install. `agent-vault` runs each command as the user `agent-vault` through `sudo`, so it can ask for your password.

The script refuses to install over the other install. Remove that one first.

If you upgrade from the old design with `rbw`: the broker does not read rbw's files. Log in again with `agent-vault login`. The script tells you which old files you can delete.

### Upgrade

Single-user install:

```sh
git pull && ./install.sh
```

Hardened install: `git pull && ./install.sh --system`, or a deploy from the phone (see "Deploy from the phone").

An upgrade keeps the login, the paired devices, the history and the Hark token. The broker restarts, and the vault keys are only in its memory, so the vault is locked after each upgrade. Run `agent-vault unlock`. The script tells you this. If the broker does not answer after the restart, the script stops with an error and shows the command for the log.

### Uninstall

```sh
./install.sh --uninstall            # single-user install
./install.sh --system --uninstall   # hardened install
```

This stops and removes the service, `agent-vaultd` and `agent-vault`. It keeps your data, and shows where it is and the command to delete it. Linger stays on: `loginctl disable-linger` turns it off.

## Desktop app

`desktop/` is a tray app for Windows, made with [Rune](https://github.com/anomalyco/rune). It connects to the broker with [iroh](https://www.iroh.computer): an encrypted QUIC connection to the broker's public key, direct when possible, through n0's relays if not. It needs no open port, certificate, or Tailscale.

- When an agent asks for something, a card shows in the corner of the screen, with Approve and Deny. The request also goes to Hark. The first answer wins, and the broker closes the other one.
- A click on Approve is enough, like a tap in Hark. The broker accepts it only from a paired device: the app proves it with its own iroh key, which it made when you paired. Any program that runs as you on that PC can use that key, so pair only a PC that you trust.
- If Hark fails, for example because the token expired, the app still works.
- The window shows the state of the vault. When the vault is locked, it shows "Vault locked" and a master password field. Type the master password and unlock. Only a paired device can unlock. The limit on wrong passwords is the same one that the terminal uses. The password goes to the broker over the encrypted iroh connection.
- Other ways to answer: the tray menu lists each open request with Approve and Deny, Windows notifications (a setting that replaces the corner card) have Approve and Deny buttons, and in the window Enter approves the first request and Esc denies it. Ctrl+Alt+V opens the window from anywhere.
- History (in the window's title bar) lists the last 200 finished requests: the result, who answered, and when. The broker keeps the last 1000 in `history.jsonl` in its data directory, with the prompt text but never a secret.
- Settings (in the window's title bar): keep the window on top, corner card or Windows notifications (one of the two), install updates automatically, global hotkey, start with Windows.
- The app keeps three files in `%AppData%\agent-vault`: `settings.json`, `config.json` (the broker's key), and `device.key` (the app's own key). A program that can read `device.key` can approve requests and unlock the vault as that device, if it also knows the master password.
- The broker can also pair a device with a passkey (Windows Hello or a security key), so that each approval needs a signature. The app does not use this yet.

Install and pair a PC:

1. Download `agent-vault.exe` from the newest GitHub release (`desktop-v…`), and start it. It installs itself for your user in `%LocalAppData%\agent-vault`, with a Start menu entry, an entry in Settings > Apps (to uninstall), and a start at login. No administrator rights are necessary.
2. On the vault machine, run `agent-vault device add "Windows PC"`. It shows a ticket (`av1.…`), valid for 10 minutes and one device.
3. Paste the ticket into the app, and press Pair.

Updates:

- In the single-user install, the broker has no deploy, so it gets no new desktop builds. Download a newer release by hand.
- In the hardened install, updates come from the broker, not from the internet:
  - GitHub Actions builds `agent-vault.exe` for each commit that changes the app. A build takes approximately 2 minutes. It takes approximately 25 minutes when `desktop/Cargo.lock` or the Rust version changed, because the build then compiles all the dependencies again.
  - `sudo agent-vault-deploy` gets that build for the commit it deploys, and shows its hash in the INSTALL prompt with the broker change. It waits a maximum of 5 minutes for GitHub to start the build and 60 minutes for the build to complete. Only after you approve does the broker serve the build.
  - GitHub keeps each build for 30 days.
  - The deploy uses only the build of the last commit. If the last commit did not change the app, GitHub has no build for it, and that deploy does not update the app, also when an earlier commit changed the app. Deploy when the last commit is one that changed the app.
  - The broker tells the paired apps about a new build at once. The apps also check 20 seconds after start, every hour, and when you click Check for updates in the tray menu or in Settings. With Install updates automatically on (the default), they download the build over iroh when no request is open, check its SHA-256, replace themselves, and restart. Otherwise the window shows Update available with an Install button, and the tray menu shows Install update.
  - The deploy reads the builds from GitHub with a read-only token. Save it once with `agent-vault github-token`.

`agent-vault device list` and `agent-vault device remove <name>` manage the paired devices. A device that you remove can no longer see or answer requests from that moment.

To render the app's screens without a display: `cargo run --manifest-path desktop/Cargo.toml -- --snap pending.png --scene pending`. The scenes:

| Scene | What it shows |
| --- | --- |
| `setup` | Not paired: the ticket field. |
| `pending`, `empty` | Two open requests, or none. |
| `offline` | The broker does not answer. |
| `settings`, `settings-unlocked` | Settings, the second one with an unlocked vault. |
| `history` | The last finished requests. |
| `update` | An update is available. |
| `locked`, `locked-typed`, `locked-error` | The vault is locked: the password field empty, with text, and after a wrong password. |
| `locked-pending` | The vault is locked and requests wait. |
| `logged-out` | The broker has no Bitwarden account. |

The app has no code signature, so Windows SmartScreen warns the first time you start it.

## Deploy from the phone

Only in the hardened install. In the single-user install, an upgrade is `git pull && ./install.sh`: without a separate user, an approval would protect nothing, because an agent that runs as you could change the broker directly.

After the first install, an agent can install a new version of the broker without SSH:

```sh
sudo agent-vault-deploy
```

1. The command reads the last commit of the repository. It does not use uncommitted changes.
2. It builds that commit as the system user `agent-vault-build`, in a sandbox. Your user cannot change the build result. The build never runs as root.
   - The build directory is new for each deploy and is removed after it. A commit that you deny cannot change what a later commit builds.
   - The crates download first, with network and without code from the commit. Then the build runs without network, so its build scripts cannot reach the internet or the broker.
3. It sends a prompt: "INSTALL new agent-vault code?", with the commit, its message, the size of the change, and the binary hash.
   - The prompt goes to the broker, through a socket in `/run/agent-vault` that only root and the vault user can reach. The broker shows it on your phone and on the paired desktops, for 14 minutes.
   - If the broker does not answer, the prompt goes to Hark only, for 5 minutes. This needs the Hark token.
4. Only if you approve, it installs the broker binary and restarts the service. If the new broker does not answer `/health`, it puts the previous version back.

After a deploy, the vault is locked, because the broker restarted. The deploy tells you to run `agent-vault unlock`. A locked broker counts as healthy.

The deploy installs only the broker binary (`agent-vaultd`). Changes to `agent-vault`, `packaging/`, `install.sh`, or `agent-vault-deploy` need `install.sh --system` over SSH. The deploy prints a list when such files changed. This keeps an agent from using a deploy to change how the service runs, or to change the command where you type your master password.

A deploy with nothing to wait for takes approximately 90 seconds until the prompt: the build starts from an empty directory each time.

When you approve, you approve a commit, not code you read. The commit message comes from the agent. Approve only when you expect a deploy.

## Tests

```sh
cargo test          # the broker
tests/deploy.sh     # the deploy script
```

- `tests/behavior.rs`, `tests/security.rs` and `tests/devices.rs` do not call the code's own functions. They start the real `agent-vaultd` with a stand-in for Hark and a real Vaultwarden server, register an account on it, send the requests that an agent sends, and check what the phone showed and what the agent got. `tests/devices.rs` connects as a desktop app over iroh.
- The tests need a Vaultwarden binary. They use `VAULTWARDEN_BIN`, or `vaultwarden` from `PATH`. On Arch Linux: `pacman -S vaultwarden`. On other systems, copy `/vaultwarden` out of the Docker image `vaultwarden/server:1.37.2-alpine`: it is a static binary that runs on any x86-64 Linux. `broker.yml` does this, with the image pinned by its digest.
- `src/` has small tests for rules that are pure functions: which sites match, the length limits of a prompt, the check of a pairing ticket, the limit on wrong passwords.
- `tests/deploy.sh` (10 checks) runs `agent-vault-deploy` as the root of a user namespace, against commits that attack the build. It needs an installed hardened agent-vault, user namespaces, and `python3`. Without a hardened install it skips.
- `install.sh --prefix DIR` installs the single-user files under `DIR`, starts nothing, and shows the `systemctl` commands. Use it with `HOME` set to a test directory to test the install without your real home.
- GitHub Actions (`broker.yml`) runs the format check, clippy, `cargo test` and shellcheck. It does not run `tests/deploy.sh`.

The tests that failed before the fix that they protect, on the old design with `rbw`:

- Seven of the ten tests in `tests/security.rs` at that time. The other three keep rules that the broker already obeyed.
- Two more broker tests: one failed poll of Hark must not lose your answer, and a device that is removed during a wait gets no list.
- Four of the checks in `tests/deploy.sh`.

## Performance

All numbers here are from the old design, when the broker started `rbw` for each request. The broker now reads the vault in its own memory, so the request times are not valid any more. They must be measured again.

The broker waits for a person, so its own speed does not limit anything. Measured on the installed broker of the old design (median of 25 requests):

| Request | Time | What the time is |
| --- | --- | --- |
| Unknown route | 0.1 ms | The broker alone. |
| Almost idle | 4 s of CPU in 1.9 hours, 25 MB | One thread. The time includes the start and 180 test requests. |
| Desktop update download, 15.5 MB | 0.35 s | Read the file and send it over iroh, on one machine. |

The rows for `/health`, `/secret` and `/change` measured `rbw` processes that no longer exist, so they are removed. One thread is enough, because an approval takes seconds.

What did cost time was the build, and the build is on the path of each deploy:

| Build | Before | Now |
| --- | --- | --- |
| Broker, after a change | 153 s | 12 s |
| Broker, clean (each deploy) | 262 s | 87 s |
| Desktop app, after a change | 114 s | 6 s |
| Windows app on GitHub | 411 s to 530 s | 101 s |
| Broker checks on GitHub | (none) | 77 s |
| Broker binary | 15.2 MB | 20.9 MB |
| Broker memory | 20 MB | 25 MB |
| Desktop binary (Linux build) | 46.0 MB | 51.2 MB |

- "Now" is also the old design: the broker had no vault code then. The vault code adds to the build time and the binary size.
- The first three rows and the sizes: "Before" used link-time optimization and one codegen unit. They made the binaries smaller. They did not make a request faster: with `rbw` out of the way, the two builds answered `/health` in 0.48 ms and 0.49 ms.
- A deploy builds the broker from an empty directory each time, for security, and still took less time than a cached build did before.
- The Windows row: GitHub gives a private repository 2 CPUs. Of the 411 s, 295 s was link-time optimization of the app's own code, and 55 s was the cache. "Before" is five builds, and "Now" is one build. Without the cache, a build takes 1240 s to 1587 s.

## Commands

| Command | Action |
| --- | --- |
| `agent-vault login [server-url]` | Log in to Bitwarden and unlock the vault. Without a URL: bitwarden.com, or the server of the earlier login. |
| `agent-vault unlock` | Unlock the vault. It asks for the master password. |
| `agent-vault lock` | Lock the vault and remove all approvals. |
| `agent-vault status` | Show the service and vault state. |
| `agent-vault sync` | Get the newest items from Bitwarden. The broker also does this every 15 minutes. |
| `agent-vault hark-token [--paste]` | Create the broker's Hark token in the browser, or paste one. |
| `agent-vault revoke` | Remove all approvals. The vault stays unlocked. |
| `agent-vault logs` | Follow the request log (sites and reasons, never passwords). |
| `agent-vault history [n]` | Show the last `n` finished requests (default 20): result, who answered (phone, a device, or an earlier approval), title, and prompt. |
| `agent-vault pending` | List password changes and new logins that were not saved to Bitwarden. |
| `agent-vault pending show <id>` | Show one of them, with the old and new password. |
| `agent-vault pending clear <id>` | Delete one of them after you fix it. `--all` deletes all. |
| `agent-vault device add [name]` | Show a ticket to pair the desktop app: one device, 10 minutes. |
| `agent-vault device list` | List the paired devices. |
| `agent-vault device remove <name>` | Remove a paired device. |
| `agent-vault github-token` | Hardened install: save a read-only GitHub token, so that deploys can get the desktop app. |
| `sudo agent-vault-deploy` | Hardened install: build and install the last commit after your approval. |

`agent-vault setup` from the old design still works, and runs `agent-vault login`.

`agent-vault` runs the `agent-vaultd` that is next to it in `~/.local/bin`, not one from `PATH`. In the hardened install, it runs `/usr/local/lib/agent-vault/agent-vaultd` as the user `agent-vault`.

## Settings

The broker reads these environment variables. The single-user service sets none of them. The hardened service sets the paths to `/var/lib/agent-vault`, `/etc/agent-vault` and `/run/agent-vault`.

| Variable | Default | Use |
| --- | --- | --- |
| `AGENT_VAULT_PORT` | `8787` | The port on 127.0.0.1. |
| `AGENT_VAULT_GRANT_SECONDS` | `900` | How long an approval for a login or an identity lasts. |
| `AGENT_VAULT_PROMPT_SECONDS` | `180` | How long a prompt waits for you. |
| `AGENT_VAULT_WAIT_SECONDS` | `45` | How long one HTTP request waits before it answers 202. |
| `AGENT_VAULT_WRITE_SECONDS` | `1800` | How long a password change waits for confirm or cancel. |
| `AGENT_VAULT_HARK_API` | `https://hark.fyi/api/agent` | The Hark API. |
| `AGENT_VAULT_HARK_TOKEN_FILE` | `$XDG_CONFIG_HOME/agent-vault/hark-token` (else `~/.config/…`) | The file with the Hark token. |
| `AGENT_VAULT_DATA_DIR` | `$XDG_STATE_HOME/agent-vault` (else `~/.local/state/…`) | The vault files, history, devices, the broker's key, the desktop build. |
| `AGENT_VAULT_STATE_DIR` | `<data dir>/pending` | Password changes that are not saved. |
| `AGENT_VAULT_CONTROL_SOCKET` | `$XDG_RUNTIME_DIR/agent-vault/control.sock` | The socket for login, unlock, lock and the other subcommands. |
| `AGENT_VAULT_DEPLOY_SOCKET` | `$XDG_RUNTIME_DIR/agent-vault/deploy.sock` | The socket for deploy approvals (hardened install). |

`agent-vaultd paths` shows the paths that the broker uses. The subcommands read the same variables as the broker. If you set `XDG_STATE_HOME` or `XDG_CONFIG_HOME` in your shell, set them also for the systemd user manager (`systemctl --user import-environment`, or `~/.config/environment.d/`), so that the service and your commands use the same files.

## API

`POST http://127.0.0.1:8787/secret`

| Field | Use |
| --- | --- |
| `type` | `login` (default), `card`, or `identity`. |
| `url` | The page where the values go. Required. |
| `reason` | A short reason. You see it on your phone. Required. The broker makes it one line and keeps the first 160 characters. |
| `name` | Card or identity item name, not case-sensitive, a maximum of 200 characters. Not necessary if the vault has only one item of that type. |
| `user` | Login only: the username, when several logins match the site. |
| `totp` | Login only: `true` to also get the one-time code. |

```json
{ "url": "https://github.com/login", "reason": "Sign in to check Actions" }
{ "type": "card", "name": "Visa", "url": "https://shop.example/checkout", "reason": "Pay for order 123" }
{ "type": "identity", "url": "https://shop.example/checkout", "reason": "Fill the shipping address" }
```

| Status | Meaning |
| --- | --- |
| 200 | Approved. Body for a login: `{name, username, password, totp?}` (`totp` only if you send `"totp": true` and the login has a code). Card: `{name, cardholder_name, brand, number, exp_month, exp_year, code}`. Identity: `{name, title, first_name, middle_name, last_name, email, phone, address1, address2, address3, city, state, postal_code, country, username}`. |
| 202 | Waiting for you. Send the same request again. |
| 400 | The request is not valid: no `url`, no `reason`, or a `type` that does not exist. |
| 403 | Denied, expired, or not delivered. `status: "used"`: the one-use card approval was already used. Also: the request came from a web page, or the item has "Master password re-prompt" on. |
| 404 | No item matches. For cards and identities, `available` lists the item names. |
| 409 | Several items match. Send `user` (login) or `name` (card, identity). |
| 413 | The body is larger than 4 KiB. |
| 502 | The broker cannot read the item, or the Bitwarden server failed. |
| 503 | The vault is locked, or no Bitwarden account is set up. |

`GET /health` answers 200 while the broker runs, also when the vault is locked: `{ok, unlocked, state, hark}`. `state` is `logged_out`, `locked`, or `unlocked`. `hark` is the state of the Hark token.

### Change a password or save a new login

```mermaid
sequenceDiagram
    participant A as Agent
    participant B as agent-vault
    participant H as Hark (iPhone)
    participant S as Website
    participant V as Bitwarden server
    A->>B: POST /change {url, reason}
    B->>H: "Agent wants to CHANGE a password"
    H-->>B: Approve
    B-->>A: {write_id, old_password, new_password}
    A->>S: Fill the change-password form
    alt The site accepted it
        A->>B: POST /confirm {write_id}
        B->>V: Save the item (the old password goes to the password history)
    else The site refused it
        A->>B: POST /cancel {write_id}
    end
```

`POST /change` changes the password of an existing login. `POST /create` saves a new login, for example after a sign-up.

| Field | Use |
| --- | --- |
| `url` | The site. Required. |
| `reason` | A short reason. Required. |
| `user` | `/change`: the username, when several logins match. `/create`: the username or email of the new account. Required for `/create`. |
| `name` | `/create` only: the item name. Default: the site host. The broker keeps the first 200 characters. |
| `length` | Password length, 12 to 128. Default: 24. |
| `symbols` | `false` if the site does not accept symbols. Default: `true`. |

For `/create`, `user` and `name` must be one line without control characters, or the answer is 400. The answer is 409 if the login exists (`/create`), or if a change for the item is open.

Each request needs a new approval. Then:

- `/change` returns `{write_id, name, username, old_password, new_password, expires_in}`.
- `/create` returns `{write_id, name, username, password, expires_in}`.
- `POST /confirm {"write_id": "..."}` saves to Bitwarden. If the save fails, the answer is 502 with `saved: false`, and you get a Hark notification.
- `POST /cancel {"write_id": "..."}` does not save.

Before a change, the broker gets the newest items from the server. A change keeps all other parts of the item as they are: notes, fields, passkeys, attachments.

A change is not lost if something goes wrong:

- The broker writes each change to its `pending` directory before it returns the password.
- If the agent cancels, does not confirm within 30 minutes, or the save fails, the file stays there. You get a Hark notification without the password. Use `agent-vault pending` to see it.
- Before it saves, the broker reads the item from the server again. It refuses the change if the password or the notes changed after the request, so it does not write over your own change.

## MCP server

The broker is also an MCP server, at `http://127.0.0.1:8787/mcp` (Streamable HTTP). It uses the same approvals and rules as the HTTP API. Each tool waits until you answer on your phone, so the agent does not need a retry loop.

| Tool | Secret | Action |
| --- | --- | --- |
| `get_login` | Yes | Username, password, and optional TOTP for a site. |
| `get_card` | Yes | A card, for one use. |
| `get_identity` | Yes | Name, email, phone, and address. |
| `change_password` | Yes | Start a password change. Returns `write_id`. |
| `save_new_login` | Yes | Start saving a new login. Returns `write_id`. |
| `confirm_write` | No | Save the change to Bitwarden. |
| `cancel_write` | No | Do not save the change. |
| `status` | No | Shows if the vault is unlocked. |
| `revoke_approvals` | No | Removes all approvals. |

Each result has `ok`. If `ok` is `false`, the result also has `status` (the HTTP status code) and `error`.

Add it to OpenCode in `~/.config/opencode/opencode.json`:

```json
{
  "mcp": {
    "servers": {
      "vault": { "type": "remote", "url": "http://127.0.0.1:8787/mcp", "oauth": false, "codemode": true }
    }
  }
}
```

The server sends its rules as MCP instructions, and OpenCode adds them to the system prompt.

Use the MCP server only with a client that runs tools inside scripts, such as OpenCode with Code Mode (`"codemode": true`). Most other clients put a tool result directly into the model context. With such a client, the secret tools send your passwords to the model.

## Instructions for agents

Use these instructions with the HTTP API. With the MCP server, the server instructions replace them.

Add this to `~/.config/opencode/AGENTS.md`:

````markdown
## Passwords

- To sign in to a website in the browser, get the credentials from agent-vault inside one `execute` script, and fill them in the same script.
- Never return, print, or log the credentials. Return only a status such as "filled".
- Never call agent-vault with the shell (`curl`). Shell output goes into the conversation.
- Give a short, true reason. The user sees it on their phone.
- On 202, send the same request again. On 403, stop and tell the user. On 503, ask the user to run `agent-vault unlock`.
- For payment and address forms, send `"type": "card"` or `"type": "identity"`, the checkout page URL, and `name` if several items exist. A card approval is for one use: get and fill the card in the same script, and do not ask again for the same payment.
- Card fields are often in a payment provider iframe. Use a frame selector, for example `iframe[title*="card"] >> frame >> [name="cardnumber"]`.
- To change a password, use `POST /change`. To save a new account after a sign-up, use `POST /create`. Never make a password yourself. Fill the form in the same script. Then send `POST /confirm` only if the site accepted the password, or `POST /cancel` if it did not. Look at the page before you decide. If you are not sure, do not confirm or cancel, and tell the user.

```js
let res;
do {
  res = await fetch("http://127.0.0.1:8787/secret", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: "https://github.com/login", reason: "Sign in to check Actions" }),
  });
} while (res.status === 202);
if (!res.ok) return `agent-vault ${res.status}: ${(await res.json()).error}`;
const { username, password } = await res.json();
await tools.browse.fill({ tab, fields: [
  { ref: usernameRef, value: username },
  { ref: passwordRef, value: password },
], submit: true });
return "filled";
```
````
