# agent-vault

A local password broker for AI agents. An agent asks for a password, you approve or deny on your iPhone (Hark Live Activity) or on a paired desktop, and the broker gives the password only after you approve.

```mermaid
sequenceDiagram
    participant A as Agent (code mode)
    participant B as agent-vault (user agent-vault)
    participant R as rbw-agent (user agent-vault)
    participant H as Hark (iPhone)
    participant P as Browser page
    A->>B: POST /secret {url, reason}
    B->>R: rbw get --raw -- url
    B->>H: Approval prompt (Live Activity)
    H-->>B: Approve
    B-->>A: {username, password}
    A->>P: browse.fill (the model does not see the values)
```

## Source

| Path | Contents |
| --- | --- |
| `src/` | The broker (`agent-vaultd`): Rust, axum, one thread. |
| `crates/protocol` | The protocol between the broker and the desktop app. |
| `desktop/` | The desktop app (Rune). |
| `tests/` | Tests that run the real broker and the real deploy script. See "Tests". |
| `agent-vault` | The command to set up, unlock, lock, and read logs. |
| `agent-vault.service` | The systemd service. It runs as the user `agent-vault`, in a sandbox. |
| `install.sh` | Builds the broker and installs all the files. |
| `agent-vault-deploy` | Builds and installs a new broker after a phone approval. |
| `.github/workflows` | `desktop.yml` builds `agent-vault.exe` on Windows. `broker.yml` runs the checks. |

The broker's modules:

| Module | Contents |
| --- | --- |
| `http`, `mcp`, `deploy` | The ways in: the HTTP API, the MCP tools, the deploy socket. |
| `secrets`, `writes` | The requests: read an item, change a password or save a new login. |
| `approvals`, `prompt` | Who may get what, and the text that you decide from. |
| `vault`, `hark`, `devices` | The outside: `rbw`, the phone, the paired desktops. |
| `history`, `log`, `files`, `site`, `reply`, `config`, `app` | Shared parts. |

The desktop app's modules:

| Module | Contents |
| --- | --- |
| `net` | The connection to the broker, and the commands that it runs. |
| `shell` | The tray, the corner card, the notifications, the hotkey. |
| `state`, `ui` | What the window shows, and how. |
| `install`, `settings` | The install in `%LocalAppData%`, updates, and the saved settings. |

## Why it is safe enough

- The broker and the vault run as a separate system user, `agent-vault`. Your agents run as `hedi`, so they cannot read the vault files, the rbw keys in memory, or the Hark token.
- Only a person can answer a Hark prompt. The agent cannot approve its own request.
- Each prompt starts with the agent that asks, for example `[diamondcatz …4f2a]`: the project folder and the end of the OpenCode session ID.
- An approval is for one agent session, one site, and one vault item. Another session must ask again. A password change can be confirmed only by the session that started it.
- An approval lasts:
  - Logins and identities: 15 minutes.
  - Cards: one use. You must approve each payment.
- For logins, the broker returns an item only if one of its saved websites is the requested site or a parent domain of it. An item for `github.com` matches `gist.github.com`. An item for `gist.github.com` does not match `github.com`.
- For identities, the broker gives only the name, email, phone, and address. It never gives the SSN, passport number, or license number.
- The phone prompt shows only the last 4 digits of a card.
- The broker can change a login's password or save a new login, after you approve. The broker makes the password, not the agent. It saves to Bitwarden only after the agent confirms that the site accepted it. The agent cannot delete items.
- The broker does not accept requests from web pages (`Origin` header) or requests with a foreign `Host` header.
- A prompt always shows the owner of the site, the item, and the reason. Each part has its own length limit, so a long value from the agent cannot push another part out of the prompt. A long site name is cut at its start, because its end says who owns it.
- If a login has a one-time code (TOTP), the prompt says "and its one-time code": the approval also covers the code for its 15 minutes.
- Text from an agent goes to `rbw` only as a value, never as an option, and cannot hold line breaks or control characters where it is shown or saved.
- The service runs in a systemd sandbox: no capabilities, a read-only system, no access to `/home`, and only its own two directories to write to.
- The files that the broker writes (history, pending changes, devices, its key) are readable only by the vault user.

Limits:

- The session ID comes from the agent. It keeps different sessions apart, but a hostile local process can send the ID of another session. Through the HTTP API, all requests share one scope.
- Cards and identities have no saved website. The site in the request is what the agent says. The broker cannot make sure that the agent uses the card on that site. Approve only payments that you expect.
- After the agent has the password, the agent controls where it goes. Approve only requests that you expect.
- If an agent can use `sudo` without a password, this separation does not protect you.
- The Windows build on GitHub keeps the compiled dependencies in a cache. A build on `main` writes the cache and a later build reads it, so code in one commit can change the app that a later commit builds, also after that commit is removed. Without the cache a build takes 21 minutes. The broker build on this machine has no such cache.

## Install

1. Build the broker and install it with the service. This needs Arch Linux (the script installs packages with `pacman`), systemd, and `cargo`:

   ```sh
   ~/Work/personal/agent-vault/install.sh
   ```

   The script builds `target/release/agent-vaultd` as your user, then uses `sudo` to install it. To install a changed version, run the script again. It restarts the broker, and the vault stays unlocked. If the broker does not answer after the restart, the script stops with an error.

2. Log in to Bitwarden as the vault user. For a self-hosted server, add its URL:

   ```sh
   agent-vault setup                          # bitwarden.com
   agent-vault setup https://vault.example.com  # self-hosted
   ```

   On bitwarden.com, `rbw register` asks for your personal API key one time, to register the device. rbw does not save the key. After the login, rotate the key in the web vault (Settings > Security > Keys > Rotate API key). The registered device continues to work.

3. Create the Hark token for the broker:

   ```sh
   agent-vault hark-token
   ```

   This needs `npx` (Node.js). It opens hark.fyi in your browser. Sign in and approve the connection "Agent Vault". It asks only for `notifications:send`, `interactions:create` and `interactions:read`, and it expires after 90 days. The token goes directly to `/etc/agent-vault/hark-token`. It is in a temporary file for some seconds only. If you have no browser on that machine, `agent-vault hark-token --paste` reads a token that you paste.

   Do not use your normal `harkctl auth login` token. It is in your home directory, where agents can read it.

   Hark does not let a program make or renew its own token. The broker checks the token every day, and sends a notification 7 days before it expires. To renew the token, run `agent-vault hark-token` again. To revoke it, remove "Agent Vault" from the Services list in the Hark dashboard.

4. Unlock the vault:

   ```sh
   agent-vault unlock
   ```

   The vault locks after 30 days without use. Unlock it again after a reboot.

## Desktop app

`desktop/` is a tray app for Windows, made with [Rune](https://github.com/anomalyco/rune). It connects to the broker with [iroh](https://www.iroh.computer): an encrypted QUIC connection to the broker's public key, direct when possible, through n0's relays if not. It needs no open port, certificate, or Tailscale.

- When an agent asks for something, a card shows in the corner of the screen, with Approve and Deny. The request also goes to Hark. The first answer wins, and the broker closes the other one.
- A click on Approve is enough, like a tap in Hark. The broker accepts it only from a paired device: the app proves it with its own iroh key, which it made when you paired. Any program that runs as you on that PC can use that key, so pair only a PC that you trust.
- If Hark fails, for example because the token expired, the app still works.
- Other ways to answer: the tray menu lists each open request with Approve and Deny, Windows notifications (a setting that replaces the corner card) have Approve and Deny buttons, and in the window Enter approves the first request and Esc denies it. Ctrl+Alt+V opens the window from anywhere.
- History (in the window's title bar) lists the last 200 finished requests: the result, who answered, and when. The broker keeps the last 1000 in `/var/lib/agent-vault/history.jsonl`, with the prompt text but never a secret.
- Settings (in the window's title bar): keep the window on top, corner card or Windows notifications (one of the two), install updates automatically, global hotkey, start with Windows.
- The app keeps three files in `%AppData%\agent-vault`: `settings.json`, `config.json` (the broker's key), and `device.key` (the app's own key). A program that can read `device.key` can approve requests as that device.
- The broker can also pair a device with a passkey (Windows Hello or a security key), so that each approval needs a signature. The app does not use this yet.

Install and pair a PC:

1. Download `agent-vault.exe` from the newest GitHub release (`desktop-v…`), and start it. The release can be older than the repository. After you pair, the app gets the newer build from the broker. It installs itself for your user in `%LocalAppData%\agent-vault`, with a Start menu entry, an entry in Settings > Apps (to uninstall), and a start at login. No administrator rights are necessary.
2. Over SSH, run `agent-vault device add "Windows PC"`. It shows a ticket (`av1.…`), valid for 10 minutes and one device.
3. Paste the ticket into the app, and press Pair.

Updates come from the broker, not from the internet:

- GitHub Actions builds `agent-vault.exe` for each commit that changes the app. A build takes approximately 2 minutes. It takes approximately 25 minutes when `desktop/Cargo.lock` or the Rust version changed, because the build then compiles all the dependencies again.
- `sudo agent-vault-deploy` gets that build for the commit it deploys, and shows its hash in the INSTALL prompt with the broker change. It waits a maximum of 5 minutes for GitHub to start the build and 60 minutes for the build to complete. Only after you approve does the broker serve the build.
- GitHub keeps each build for 30 days.
- The deploy uses only the build of the last commit. If the last commit did not change the app, GitHub has no build for it, and that deploy does not update the app, also when an earlier commit changed the app. Deploy when the last commit is one that changed the app.
- The broker tells the paired apps about a new build at once. The apps also check 20 seconds after start, every hour, and when you click Check for updates in the tray menu or in Settings. With Install updates automatically on (the default), they download the build over iroh when no request is open, check its SHA-256, replace themselves, and restart. Otherwise the window shows Update available with an Install button, and the tray menu shows Install update.
- The deploy reads the builds from GitHub with a read-only token. Save it once with `agent-vault github-token` over SSH.

`agent-vault device list` and `agent-vault device remove <name>` manage the paired devices. A device that you remove can no longer see or answer requests from that moment.

To render the app's screens without a display: `cargo run --manifest-path desktop/Cargo.toml -- --snap pending.png --scene pending` (scenes: `setup`, `pending`, `empty`, `offline`, `settings`, `history`, `update`).

The app has no code signature, so Windows SmartScreen warns the first time you start it.

## Deploy from the phone

After the first install, an agent can install a new version of the broker without SSH:

```sh
sudo agent-vault-deploy
```

`install.sh` adds a sudo rule that lets your user run this one command without a password, with no arguments.

1. The command reads the last commit of the repository. It does not use uncommitted changes.
2. It builds that commit as the system user `agent-vault-build`, in a sandbox. Your user cannot change the build result. The build never runs as root.
   - The build directory is new for each deploy and is removed after it. A commit that you deny cannot change what a later commit builds.
   - The crates download first, with network and without code from the commit. Then the build runs without network, so its build scripts cannot reach the internet or the broker.
3. It sends a prompt: "INSTALL new agent-vault code?", with the commit, its message, the size of the change, and the binary hash.
   - The prompt goes to the broker, through a socket in `/run/agent-vault` that only root and the vault user can reach. The broker shows it on your phone and on the paired desktops, for 14 minutes.
   - If the broker does not answer, the prompt goes to Hark only, for 5 minutes.
4. Only if you approve, it installs the broker binary and restarts the service. If the new broker does not start, it puts the previous version back.

The deploy installs only the broker binary (`agent-vaultd`). Changes to `agent-vault`, `agent-vault.service`, `install.sh`, or `agent-vault-deploy` need `install.sh` over SSH. The deploy prints a list when such files changed. This keeps an agent from using a deploy to change how the service runs, or to change the command where you type your master password.

A deploy with nothing to wait for takes approximately 90 seconds until the prompt: the build starts from an empty directory each time.

When you approve, you approve a commit, not code you read. The commit message comes from the agent. Approve only when you expect a deploy.

## Tests

```sh
cargo test          # the broker
tests/deploy.sh     # the deploy script
```

- `tests/behavior.rs`, `tests/security.rs` and `tests/devices.rs` (36 tests) do not call the code's own functions. They start the real `agent-vaultd` with a stand-in for Hark and for `rbw`, send the requests that an agent sends, and check what the phone showed and what the agent got. `tests/devices.rs` connects as a desktop app over iroh.
- `src/` has 13 small tests for rules that are pure functions: which sites match, the length limits of a prompt, the check of a pairing ticket.
- `tests/deploy.sh` (9 checks) runs `agent-vault-deploy` as the root of a user namespace, against commits that attack the build. It needs an installed agent-vault, user namespaces, and `python3`. Without an installed agent-vault it skips.
- GitHub Actions (`broker.yml`) runs the format check, clippy, `cargo test` and shellcheck. It does not run `tests/deploy.sh`.

The tests that failed before the fix that they protect:

- Seven of the ten tests in `tests/security.rs`. The other three keep rules that the broker already obeyed.
- Two more broker tests: one failed poll of Hark must not lose your answer, and a device that is removed during a wait gets no list.
- Four of the checks in `tests/deploy.sh`.

## Performance

The broker waits for a person, so its own speed does not limit anything. Measured on the installed broker (median of 25 requests, 6 for `/change`):

| Request | Time | What the time is |
| --- | --- | --- |
| Unknown route | 0.1 ms | The broker alone. |
| `/health` | 1.1 ms | One `rbw` process. |
| `/secret`, no login matches | 45 ms | Two `rbw` processes: `unlocked` and `get`. |
| `/secret`, no card matches | 39 ms | Two `rbw` processes: `unlocked` and `list`. |
| `/change`, no login matches | 363 ms | `rbw sync` talks to Bitwarden. |
| Almost idle | 4 s of CPU in 1.9 hours, 25 MB | One thread. The time includes the start and 180 test requests. |
| Desktop update download, 15.5 MB | 0.35 s | Read the file and send it over iroh, on one machine. |

An approval takes seconds, so 45 ms is about 1 % of a request. A cache or a pool of `rbw` processes would add code that holds secrets and would save nothing that a person can see. One thread is enough for the same reason.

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

- The first three rows and the sizes: "Before" used link-time optimization and one codegen unit. They made the binaries smaller. They did not make a request faster: with `rbw` out of the way, the two builds answer `/health` in 0.48 ms and 0.49 ms.
- A deploy now builds the broker from an empty directory each time, for security, and still takes less time than a cached build did before.
- The Windows row: GitHub gives a private repository 2 CPUs. Of the 411 s, 295 s was link-time optimization of the app's own code, and 55 s was the cache. "Before" is five builds, and "Now" is one build. Without the cache, a build takes 1240 s to 1587 s.

## Commands

| Command | Action |
| --- | --- |
| `agent-vault setup [server-url]` | Configure `rbw` for the vault user and log in to Bitwarden. |
| `agent-vault hark-token [--paste]` | Create the broker's Hark token in the browser, or paste one. |
| `agent-vault github-token` | Save a read-only GitHub token, so that deploys can get the desktop app. |
| `agent-vault unlock` | Unlock the vault. |
| `agent-vault lock` | Lock the vault and remove all approvals. |
| `agent-vault revoke` | Remove all approvals. The vault stays unlocked. |
| `agent-vault status` | Show the service and vault state. |
| `agent-vault logs` | Follow the request log (sites and reasons, never passwords). |
| `agent-vault history [n]` | Show the last `n` finished requests (default 20): result, who answered (phone, a device, or an earlier approval), title, and prompt. |
| `agent-vault pending` | List password changes and new logins that were not saved to Bitwarden. |
| `agent-vault pending show <id>` | Show one of them, with the old and new password. |
| `agent-vault pending clear <id>` | Delete one of them after you fix it. `--all` deletes all. |
| `agent-vault device add [name]` | Show a ticket to pair the desktop app: one device, 10 minutes. |
| `agent-vault device list` | List the paired devices. |
| `agent-vault device remove <name>` | Remove a paired device. |
| `sudo agent-vault-deploy` | Build and install the last commit after your approval. |

## Settings

The broker reads these environment variables. The installed service sets none of them.

| Variable | Default | Use |
| --- | --- | --- |
| `AGENT_VAULT_PORT` | `8787` | The port on 127.0.0.1. |
| `AGENT_VAULT_GRANT_SECONDS` | `900` | How long an approval for a login or an identity lasts. |
| `AGENT_VAULT_PROMPT_SECONDS` | `180` | How long a prompt waits for you. |
| `AGENT_VAULT_WAIT_SECONDS` | `45` | How long one HTTP request waits before it answers 202. |
| `AGENT_VAULT_WRITE_SECONDS` | `1800` | How long a password change waits for confirm or cancel. |
| `AGENT_VAULT_RBW` | `rbw` | The `rbw` program. |
| `AGENT_VAULT_HARK_API` | `https://hark.fyi/api/agent` | The Hark API. |
| `AGENT_VAULT_HARK_TOKEN_FILE` | `/etc/agent-vault/hark-token` | The file with the Hark token. |
| `AGENT_VAULT_DATA_DIR` | `/var/lib/agent-vault` | History, devices, the broker's key, the desktop build. |
| `AGENT_VAULT_STATE_DIR` | `/var/lib/agent-vault/pending` | Password changes that are not saved. |
| `AGENT_VAULT_DEPLOY_SOCKET` | `/run/agent-vault/deploy.sock` | The socket for deploy approvals. |

The command `agent-vault` and the deploy script use the default port and paths.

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
| 403 | Denied, expired, or not delivered. `status: "used"`: the one-use card approval was already used. Also: the request came from a web page. |
| 404 | No item matches. For cards and identities, `available` lists the item names. |
| 409 | Several items match. Send `user` (login) or `name` (card, identity). |
| 413 | The body is larger than 4 KiB. |
| 502 | `rbw` failed, or gave an answer that the broker cannot use. |
| 503 | The vault is locked. |

### Change a password or save a new login

```mermaid
sequenceDiagram
    participant A as Agent
    participant B as agent-vault
    participant H as Hark (iPhone)
    participant S as Website
    A->>B: POST /change {url, reason}
    B->>H: "Agent wants to CHANGE a password"
    H-->>B: Approve
    B-->>A: {write_id, old_password, new_password}
    A->>S: Fill the change-password form
    alt The site accepted it
        A->>B: POST /confirm {write_id}
        B->>B: rbw edit (old password goes to the password history)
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

For `/create`, `user` and `name` must be one line without control characters, or the answer is 400. The answer is 409 if the login exists (`/create`), if a change for the item is open, or if `rbw` would change the item's notes (`/change`).

Each request needs a new approval. Then:

- `/change` returns `{write_id, name, username, old_password, new_password, expires_in}`.
- `/create` returns `{write_id, name, username, password, expires_in}`.
- `POST /confirm {"write_id": "..."}` saves to Bitwarden. If the save fails, the answer is 502 with `saved: false`, and you get a Hark notification.
- `POST /cancel {"write_id": "..."}` does not save.

Before a change, and again before it saves, the broker runs `rbw sync`. The vault also syncs by itself when Bitwarden sends a change notification.

A change is not lost if something goes wrong:

- The broker writes each change to `/var/lib/agent-vault/pending/` before it returns the password.
- If the agent cancels, does not confirm within 30 minutes, or the save fails, the file stays there. You get a Hark notification without the password. Use `agent-vault pending` to see it.
- The broker refuses a change if the item changed in Bitwarden after the request, so it does not write over your own change.
- rbw removes note lines that start with `#` when it saves an item. The broker refuses to change such items, so you do not lose notes.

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
