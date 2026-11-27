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
| `src/` | The broker (`agent-vaultd`): Rust, axum, one thread. It also has the subcommands of `agent-vault`. |
| `crates/protocol` | The protocol between the broker and the desktop app. |
| `crates/client` | The desktop app's connection to the broker, without a window. The app uses it, and the tests run it against a real broker. |
| `desktop/` | The desktop app (Rune). |
| `tests/` | Tests that run the real broker against a real Vaultwarden server. See "Tests". |
| `agent-vault` | The command that you use: a short script that runs the `agent-vaultd` that is next to it. |
| `install.sh` | Builds the broker and installs it. See "Install". |
| `agent-vault.service` | The systemd user service. |
| `.github/workflows` | `desktop.yml` builds `agent-vault.exe` on Windows and publishes it as a GitHub release. `broker.yml` runs the checks. |

The broker's modules:

| Module | Contents |
| --- | --- |
| `http`, `mcp` | The ways in for programs: the HTTP API and the MCP tools. |
| `control`, `cli` | Your way in: the control socket, and the subcommands that use it. The master password goes only here. |
| `secrets`, `writes` | The requests: read an item, change a password or save a new login. |
| `approvals`, `prompt` | Who may get what, and the text that you decide from. |
| `vault/` | The Bitwarden vault, on rbw's library: `store` (the files), `server` (the Bitwarden server), `items` (keys and decryption), `limit` (the limit on wrong master passwords). |
| `hark`, `devices`, `github` | The phone, the paired desktops, and the desktop builds on GitHub releases. |
| `history`, `log`, `files`, `site`, `reply`, `config`, `app` | Shared parts. |

The desktop app's modules:

| Module | Contents |
| --- | --- |
| `net` | Starts `crates/client` with the app's files, its name and its updater. |
| `shell` | The tray, the corner card, the notifications, the hotkey. |
| `wording` | The words for a request and for the state, the same in each place that shows them. |
| `state`, `ui` | What the window shows, and how. |
| `install`, `settings` | The install in `%LocalAppData%`, updates, and the saved settings. |

## Why it is safe enough

The broker runs as you, as a systemd user service. You need no root, and no other user. This protects less than a broker that runs as a separate user would. Read "What it does not protect" before you install it.

### What holds

- The vault keys are only in the broker's memory. Other processes of the same user cannot read that memory: the broker sets `PR_SET_DUMPABLE=0`, so `/proc/PID/mem`, ptrace, gdb and core dumps are refused. A test checks `/proc/PID/mem`.
- No file has the master password, a key that is not encrypted, or a decrypted item. A test checks this. The files on disk have the items as Bitwarden encrypts them, and the vault key encrypted with a key that only the master password gives. So the files are as safe as your master password is hard to guess: see "What it does not protect".
- The master password goes only to the control socket (mode 0600, in a directory with mode 0700). It never goes to the HTTP API, an argument, or an environment variable.
- After 5 wrong master passwords, each attempt must wait: 30 seconds, then twice as long each time, to a maximum of 10 minutes. The terminal and the paired desktops share this limit. The limit is in the broker's memory, so it starts again when the broker starts again.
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

### What it does not protect

The broker's files and program belong to you. So every program that runs as you, an AI agent too, can change them. An agent that sets out to attack the machine can:

- Replace `agent-vaultd` or the `agent-vault` script, or put a false one earlier in `PATH`. It then gets the master password at the next unlock.
- Edit `devices.json` to pair a device of its own, and then approve its own requests.
- Replace the desktop build in the data directory. Paired apps download it, and with automatic updates on, they install it and run it.
- Read the Bitwarden refresh token in `session.json`, and with it change or delete vault items. It cannot read them: the items stay encrypted.
- Guess your master password with no limit. `session.json` has the vault key, encrypted with a key that the master password gives. An agent can copy the file and try passwords on its own, where the broker's limit on wrong passwords does not apply. A long master password that is not a known phrase is the only protection.
- Start the broker again to remove the limit on wrong passwords, and then try passwords through the control socket.
- Read the Hark token. With it, it can send prompts to your phone. It cannot answer them.
- Replace the Hark token with the token of another Hark account, and tell the broker to read it. The prompts then go to the phone of that account, and that person can approve.
- Read the GitHub token. With it, it can read the private repository: the code, its history, and the releases.

New desktop builds also come without your approval:

- A paired app installs what the broker serves, if it matches the SHA-256 that the same broker gives.
- The broker serves what the newest GitHub release holds, if it matches the release's own `agent-vault.exe.sha256`.
- The release holds what GitHub Actions built from `main`.

So each commit on `main` that changes the app reaches each paired PC, and no person approves it. The hash checks find a damaged download, not a bad build. This is the cost of one install: before, a deploy needed an approval on the phone. Turn off "Install updates automatically" in the app's Settings if you want to start each update yourself.

Such an agent can also read your SSH keys, your cloud credentials and your browser profiles, with or without agent-vault. So agent-vault protects you from an agent that is tricked or careless, not from one that attacks.

## Limits

- The automatic tests run against Vaultwarden, and against a stand-in for the parts in which Bitwarden's cloud differs. On bitwarden.com itself, one login with an emailed code worked by hand on one account. No test repeats that. bitwarden.eu is not tried.
- Two-step login works with an authenticator app or with email codes. Other methods (security keys, Duo, YubiKey OTP) do not work. Turn on an authenticator app or email codes for the account.
- The vault locks each time the broker stops: after an upgrade, a crash, or a reboot. Run `agent-vault unlock` again.
- The session ID comes from the agent. It keeps different sessions apart, but a hostile local process can send the ID of another session. Through the HTTP API, all requests share one scope.
- Cards and identities have no saved website. The site in the request is what the agent says. The broker cannot make sure that the agent uses the card on that site. Approve only payments that you expect.
- After the agent has the password, the agent controls where it goes. Approve only requests that you expect.
- The Windows build on GitHub keeps the compiled dependencies in a cache. A build on `main` writes the cache and a later build reads it, so code in one commit can change the app that a later commit builds, also after that commit is removed. Without the cache a build takes 21 minutes. The broker build on this machine has no such cache.

## Requirements

- Linux with systemd.
- `cargo` (Rust), to build the broker. Get it from your package manager or from <https://rustup.rs>.
- `curl`, for the install.
- `npx` (Node.js), for the Hark sign-in in the browser. Not necessary with `agent-vault hark-token --paste`.
- A Bitwarden account, on bitwarden.com or on a server of your own (Vaultwarden).
- The Hark app on an iPhone, or the desktop app on a Windows PC, to approve.

## Install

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

   On bitwarden.com, the first login from a new broker needs one more step, because the server does not know the device:

   - Usually, Bitwarden sends a verification code to your email address. `agent-vault login` says so and asks for the code. Type the code from the newest email.
   - If the server asks for it, `agent-vault login` asks one time for your personal API key (web vault: Settings > Security > Keys > View API key), and registers the device. The broker does not save the key. After the login, you can rotate the key in the web vault.

   The emailed code worked by hand on one bitwarden.com account. The API key step ran only against a stand-in. If `agent-vault login` fails, it shows what the server said. If the server wants the API key and the command does not ask for it, run `agent-vault register`, and then `agent-vault login` again.

3. Create the Hark token for the broker:

   ```sh
   agent-vault hark-token
   ```

   This needs `npx` (Node.js). It opens hark.fyi in your browser. Sign in and approve the connection "Agent Vault". It asks only for `notifications:send`, `interactions:create` and `interactions:read`, and it expires after 90 days. The token goes to `~/.config/agent-vault/hark-token` (mode 0600). If you have no browser on that machine, `agent-vault hark-token --paste` reads a token that you paste.

   Use this token, not your normal `harkctl auth login` token: it has fewer permissions, and you can revoke it alone. Agents that run as you can read both tokens.

   Hark does not let a program make or renew its own token. The broker checks the token every day, and sends a notification 7 days before it expires. To renew the token, run `agent-vault hark-token` again. To revoke it, remove "Agent Vault" from the Services list in the Hark dashboard.

4. Add the MCP server to OpenCode. See "MCP server".

5. If you use the desktop app, save a GitHub token, so that the broker gets the new builds of the app:

   ```sh
   agent-vault github-token
   ```

   The repository is private, so its releases need a token. Make a fine-grained personal access token at <https://github.com/settings/personal-access-tokens/new>: repository access only `heditwo/agent-vault`, and the permission Contents: Read-only (GitHub adds Metadata: Read-only). Releases and their files need no other permission. The command reads the token without echo (or from stdin with `--stdin`), checks it with GitHub, and saves it to `~/.config/agent-vault/github-token` (mode 0600). A token that GitHub refuses is not saved. Agents that run as you can read this token too, so give it no other repository and no other permission.

The broker starts also without a Hark token and without a Bitwarden account. Then it answers `/health`, and `agent-vault login` works.

### Upgrade

```sh
git pull && ./install.sh
```

An upgrade keeps the login, the paired devices, the history and the tokens. The broker restarts, and the vault keys are only in its memory, so the vault is locked after each upgrade. Run `agent-vault unlock`. The script tells you this. If the broker does not answer after the restart, the script stops with an error and shows the command for the log.

If you upgrade from the old design with `rbw`: the broker does not read rbw's files. Log in again with `agent-vault login`.

### Uninstall

```sh
./install.sh --uninstall
```

This stops and removes the service, `agent-vaultd` and `agent-vault`. It keeps your data, and shows where it is and the command to delete it. Linger stays on: `loginctl disable-linger` turns it off.

## Desktop app

`desktop/` is a tray app for Windows, made with [Rune](https://github.com/anomalyco/rune). It connects to the broker with [iroh](https://www.iroh.computer): an encrypted QUIC connection to the broker's public key, direct when possible, through n0's relays if not. It needs no open port, certificate, or Tailscale.

- When an agent asks for something, a card shows in the corner of the screen, with Approve and Deny. The request also goes to Hark. The first answer wins, and the broker closes the other one.
- A request shows what the agent gets and for which site ("Password for github.com"), the vault item, and, in a frame of its own, the agent's name and its reason. The frame holds the only text that the agent wrote. The broker sends these parts one by one, so the app does not find them in the prompt's text.
- A click on Approve is enough, like a tap in Hark. The broker accepts it only from a paired device: the app proves it with its own iroh key, which it made when you paired. Any program that runs as you on that PC can use that key, so pair only a PC that you trust.
- If Hark fails, for example because the token expired, the app still works.
- The title bar shows the state in one or two words: Unlocked, Locked, Signed out, Offline, Not paired. When the vault is locked, the window shows "Vault locked" and a master password field. Type the master password and unlock. Only a paired device can unlock. The limit on wrong passwords is the same one that the terminal uses. The password goes to the broker over the encrypted iroh connection.
- Other ways to answer: the tray menu lists the first three open requests with Approve and Deny, Windows notifications have Approve and Deny buttons, and in the window Enter approves the first request and Esc denies it. Ctrl+Alt+V opens the window from anywhere. While the vault is locked, Enter belongs to the password field and answers no request.
- History lists the last 200 finished requests: the request, the result, who answered, and when. The broker keeps the last 1000 in `history.jsonl` in its data directory, with the prompt text but never a secret.
- Settings: lock the vault, forget the vault, where new requests show (corner card, Windows notification, or the tray only), the global hotkey, keep the window on top, start with Windows, install updates automatically.
- "Forget this vault" removes the pairing on the PC and tells the broker to remove the PC from its list. The same button is on the card that shows when the vault cannot be reached, so a vault that no longer exists cannot trap the app. If you remove the PC with `agent-vault device remove`, the app goes back to the pairing card by itself.
- The result of a command shows for some seconds at the bottom of the window, and a click removes it. A wrong master password and a refused ticket show on their own card.
- The app keeps three files in `%AppData%\agent-vault`: `settings.json`, `config.json` (the broker's key), and `device.key` (the app's own key). A program that can read `device.key` can approve requests and unlock the vault as that device, if it also knows the master password.
- The broker can also pair a device with a passkey (Windows Hello or a security key), so that each approval needs a signature. The app does not use this yet.

Install and pair a PC:

1. Download `agent-vault.exe` from the newest GitHub release (`desktop-v…`), and start it. It installs itself for your user in `%LocalAppData%\agent-vault`, with a Start menu entry, an entry in Settings > Apps (to uninstall), and a start at login. No administrator rights are necessary.
2. On the vault machine, run `agent-vault device add "Windows PC"`. It asks for the master password and shows a ticket (`av1.…`), valid for 10 minutes and one device.
3. Paste the ticket into the app, and press Pair.

Updates come from the broker, not from the internet. The apps have no GitHub token:

- GitHub Actions builds `agent-vault.exe` for each commit on `main` that changes the app, and publishes it as a release with its `agent-vault.exe.sha256`. A build takes approximately 2 minutes. It takes approximately 25 minutes when `desktop/Cargo.lock` or the Rust version changed, because the build then compiles all the dependencies again.
- Each build has its own release, tagged `desktop-v<version>-<commit>`, and the newest is marked "Latest". The tag holds the full commit, so the broker sees which build a release is without a download. Old releases stay, so that you can install an older build by hand. Delete them on GitHub when you do not need them.
- The broker reads the newest release with the GitHub token: at start, every 6 hours, and when you run `agent-vault desktop-update`. When the release has another commit than the build that the broker serves, the broker downloads `agent-vault.exe` (a maximum of 200 MB) and `agent-vault.exe.sha256`, checks the SHA-256, and only then serves the new build. If something fails, the broker writes one line to its log and keeps the earlier build.
- Without a GitHub token, the broker gets no builds. It says so in its log at start and in `agent-vault status`.
- The broker tells the paired apps about a new build at once. The apps also check 20 seconds after start, every hour, and when you click Check for updates in the tray menu or in Settings. With Install updates automatically on (the default), they download the build over iroh when no request is open, check its SHA-256, replace themselves, and restart. Otherwise the window shows that the update is ready, with an "Install now" button, and the tray menu shows "Install update".
- Releases from before this design (`desktop-v0.1.0` to `desktop-v0.3.0`) have no commit in their tag. The broker does not serve them.

Read "What it does not protect" for what this trusts.

`agent-vault device list` and `agent-vault device remove <name>` manage the paired devices. A device that you remove can no longer see or answer requests from that moment.

To render the app's screens without a display: `cargo run --manifest-path desktop/Cargo.toml -- --snap pending.png --scene pending`. The scenes:

| Scene | What it shows |
| --- | --- |
| `connecting` | The first try to reach the broker. |
| `setup`, `setup-error` | Not paired: the ticket field, and a ticket that the broker refused. |
| `empty`, `pending`, `pending-busy` | No open request, two, and two with an approval under way. |
| `long` | The longest values that the broker sends, and a request from an older broker. |
| `offline`, `offline-forget` | The broker does not answer, and the question before the pairing is removed. |
| `update`, `update-installing` | An update is ready, and an update installs. |
| `locked`, `locked-typed`, `locked-error` | The vault is locked: the password field empty, with text, and after a wrong password. |
| `locked-pending` | The vault is locked and requests wait. |
| `logged-out` | The broker has no Bitwarden account. |
| `notice`, `notice-error` | The result of a command at the bottom of the window. |
| `history`, `history-empty` | The finished requests, and none. |
| `settings`, `settings-locked`, `settings-forget`, `settings-update`, `settings-unpaired` | Settings in each state of the vault and the pairing. |
| `card`, `card-more`, `card-long` | The corner card, drawn in the window: one request, two, and the longest values with a failure. |

Add `--theme light` for the light appearance, and `--script FILE.json --tree out.json` to press buttons and read the result.

The app has no code signature, so Windows SmartScreen warns the first time you start it.

For the options of an iPhone app of your own in place of Hark, see [docs/ios-app.md](docs/ios-app.md).

## Tests

```sh
cargo test
```

- `tests/behavior.rs`, `tests/security.rs` and `tests/devices.rs` do not call the code's own functions. They start the real `agent-vaultd` with a stand-in for Hark and a real Vaultwarden server, register an account on it, send the requests that an agent sends, and check what the phone showed and what the agent got. `tests/devices.rs` connects as a desktop app over iroh. `tests/updates.rs` runs the broker against a stand-in for GitHub's releases API, which needs the token and sends each download through a redirect, as GitHub does.
- `tests/app.rs` runs the desktop app's own connection code (`crates/client`) against the real broker: pairing with a ticket, a refused ticket, a request and its parts, an approval, unlock and lock, "Forget this vault", a PC that was removed, a vault that is gone, and an update with a good and a bad checksum. It reads the same snapshot that the window draws.

What is real and what is a stand-in:

| Part | In the tests |
| --- | --- |
| The broker | Real: the `agent-vaultd` binary. |
| The Bitwarden server | Real: Vaultwarden. |
| Bitwarden's cloud (new-device check) | A stand-in in front of Vaultwarden, written from Bitwarden's server source. |
| Hark | A stand-in. No test calls Hark itself. |
| GitHub's releases API | A stand-in. |
| The desktop app's connection | Real code, with no relay and no address lookup: it connects on this machine. |
| The desktop app's window, tray, corner card, notifications and installer | Not tested. The window is rendered and read by hand, and Windows code is only compiled, on GitHub. |
- The tests need a Vaultwarden binary. They use `VAULTWARDEN_BIN`, or `vaultwarden` from `PATH`. On Arch Linux: `pacman -S vaultwarden`. On other systems, copy `/vaultwarden` out of the Docker image `vaultwarden/server:1.37.2-alpine`: it is a static binary that runs on any x86-64 Linux. `broker.yml` does this, with the image pinned by its digest.
- `src/` has small tests for rules that are pure functions: which sites match, the length limits of a prompt, the check of a pairing ticket, the limit on wrong passwords.
- `install.sh --prefix DIR` installs the files under `DIR`, starts nothing, and shows the `systemctl` commands. Use it with `HOME` set to a test directory to test the install without your real home.
- GitHub Actions (`broker.yml`) runs the format check, clippy, `cargo test` and shellcheck.

The tests that failed before the fix that they protect, on the old design with `rbw`:

- Seven of the ten tests in `tests/security.rs` at that time. The other three keep rules that the broker already obeyed.
- Two more broker tests: one failed poll of Hark must not lose your answer, and a device that is removed during a wait gets no list.

## Performance

The broker waits for a person, so its own speed does not limit anything. Measured on the installed release build, with a test account of 6 items on a local Vaultwarden (median of 200 requests):

| Request | Time | What the time is |
| --- | --- | --- |
| Unknown route | 0.15 ms | The broker alone. |
| `/health` | 0.15 ms | Reads the state in memory. |
| `/secret`, no login matches | 0.16 ms | Decrypts the websites of each login to compare them. |
| `/secret`, no card matches | 0.16 ms | Decrypts the name of each card. |
| `agent-vault unlock` | 15 ms | The key derivation: PBKDF2 with 100 000 iterations, the lowest that the server accepts. |
| `agent-vault lock` | 3 ms | |
| Memory | 23 MB | Two threads: the second runs the key derivation. |

- The old design started an `rbw` process for each step, so a lookup took 39 ms to 45 ms and `/health` took 1 ms. The broker now reads the vault in its own memory.
- A lookup decrypts the websites of each login, so its time grows with the number of logins. It is not measured with a large vault. An approval takes seconds, so this has much room.
- An account with the default 600 000 iterations takes approximately six times as long to unlock. That is not measured.
- A password change and a sync talk to the Bitwarden server, so the network sets their time. They are not measured.

The build:

| Build | Time or size |
| --- | --- |
| Broker, clean, release | 103 s |
| Broker, after a change, release | 19 s |
| Broker binary | 23.6 MB |
| The tests, after the build | 20 s to 40 s |

These are for the broker with the vault inside. Before the vault moved in, a clean build took 87 s and the binary was 20.9 MB.

The release profile has no link-time optimization. With it and one codegen unit, a clean build took 262 s and a build after a change took 153 s, for a binary of 15.2 MB. It did not make a request faster: the two builds answered `/health` in 0.48 ms and 0.49 ms.

These numbers are from before the vault moved into the broker, and are not measured again:

| Build | Time or size |
| --- | --- |
| Desktop app, after a change | 6 s (114 s with link-time optimization) |
| Desktop binary (Linux build) | 51.2 MB |
| Windows app on GitHub, with the cache | 101 s |
| Windows app on GitHub, without the cache | 1240 s to 1587 s |
| Broker checks on GitHub | 77 s |
| Desktop update download, 15.5 MB, over iroh on one machine | 0.35 s |

GitHub gives a private repository 2 CPUs, which is why the build without the cache is slow.

## Commands

| Command | Action |
| --- | --- |
| `agent-vault login [server-url]` | Log in to Bitwarden and unlock the vault. Without a URL: bitwarden.com, or the server of the earlier login. |
| `agent-vault register [server-url]` | Give the server your personal API key. Only necessary if `agent-vault login` does not ask for it. |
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
| `agent-vault github-token [--stdin]` | Save the GitHub token that gets the desktop builds. |
| `agent-vault desktop-update` | Get the newest desktop build from GitHub now. It shows "up to date" or the build that it got. |

`agent-vault setup` from the old design still works, and runs `agent-vault login`.

`agent-vault` runs the `agent-vaultd` that is next to it in `~/.local/bin`, not one from `PATH`.

## Settings

The broker reads these environment variables. The service sets none of them.

| Variable | Default | Use |
| --- | --- | --- |
| `AGENT_VAULT_PORT` | `8787` | The port on 127.0.0.1. |
| `AGENT_VAULT_GRANT_SECONDS` | `900` | How long an approval for a login or an identity lasts. |
| `AGENT_VAULT_PROMPT_SECONDS` | `180` | How long a prompt waits for you. |
| `AGENT_VAULT_WAIT_SECONDS` | `45` | How long one HTTP request waits before it answers 202. |
| `AGENT_VAULT_WRITE_SECONDS` | `1800` | How long a password change waits for confirm or cancel. |
| `AGENT_VAULT_HARK_API` | `https://hark.fyi/api/agent` | The Hark API. |
| `AGENT_VAULT_HARK_TOKEN_FILE` | `$XDG_CONFIG_HOME/agent-vault/hark-token` (else `~/.config/…`) | The file with the Hark token. |
| `AGENT_VAULT_GITHUB_TOKEN_FILE` | `$XDG_CONFIG_HOME/agent-vault/github-token` (else `~/.config/…`) | The file with the GitHub token. |
| `AGENT_VAULT_GITHUB_REPO` | `heditwo/agent-vault` | The repository with the desktop releases. |
| `AGENT_VAULT_GITHUB_API` | `https://api.github.com` | The GitHub API. |
| `AGENT_VAULT_DATA_DIR` | `$XDG_STATE_HOME/agent-vault` (else `~/.local/state/…`) | The vault files, history, devices, the broker's key, the desktop build. |
| `AGENT_VAULT_STATE_DIR` | `<data dir>/pending` | Password changes that are not saved. |
| `AGENT_VAULT_CONTROL_SOCKET` | `$XDG_RUNTIME_DIR/agent-vault/control.sock` | The socket for login, unlock, lock and the other subcommands. |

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
