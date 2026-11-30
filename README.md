# agent-vault

A local password broker for AI agents. An agent asks for a password, you approve on your paired iPhone or Windows PC, and only then does the broker give it.

The broker holds your Bitwarden vault itself: an encrypted copy of the items on disk, and the keys only in memory.

```mermaid
sequenceDiagram
    participant A as Agent (code mode)
    participant B as agent-vaultd
    participant H as iPhone or paired PC
    participant P as Browser page
    A->>B: get_login {url, reason}
    B->>H: Approval prompt
    H-->>B: Approve
    B-->>A: {username, password}
    A->>P: Fill the form (the model does not see the values)
```

## Security

- The vault keys are only in the broker's memory. Other processes that run as you cannot read that memory.
- The master password goes only to the control socket or from a paired PC. It is in no file.
- An approval is for one agent session, one site, one vault item and what the prompt showed. It lasts 15 minutes for a login or an identity, and one use for a card.
- A prompt shows who asks, the site, the item, the reason, and each fact that the approval gives beyond the item, for example the one-time codes.
- A locked vault gives nothing. A lock ends all open prompts.

The broker runs as you, so a program that runs as you can replace its files. It protects you from an agent that is tricked or careless, not from one that attacks. Read [docs/security.md](docs/security.md) before you install it.

## Install

You need Linux with systemd, `cargo`, `curl`, a Bitwarden account, and the iPhone app ([ios/README.md](ios/README.md)) or the desktop app on a Windows PC.

1. Install the broker. Do not use `sudo`.

   ```sh
   ./install.sh
   ```

2. Log in to Bitwarden.

   ```sh
   agent-vault login                              # bitwarden.com
   agent-vault login https://vault.example.com    # a server of your own
   ```

   On bitwarden.com, the first login also asks for a code that Bitwarden sends to your email address.

3. Pair your iPhone or PC. Scan the QR code with the iPhone app, or paste the ticket into the desktop app.

   ```sh
   agent-vault device add "iPhone"
   ```

   The command shows the fingerprint of the broker. The app shows the fingerprint of the ticket. Confirm in the app only if the two are the same.

4. Add the MCP server to `~/.config/opencode/opencode.json`.

   ```json
   {
     "mcp": {
       "servers": {
         "vault": { "type": "remote", "url": "http://127.0.0.1:8787/mcp", "oauth": false, "codemode": true }
       }
     }
   }
   ```

5. For the desktop app only: save a GitHub token, so that the broker gets new builds of the app. Make a fine-grained token for this repository only, with Contents: Read-only.

   ```sh
   agent-vault github-token
   ```

To upgrade, run `git pull && ./install.sh`. To remove the broker and keep your data, run `./install.sh --uninstall`. `install.sh` always builds into `./target` and installs only the binary that it built.

Update the broker, the iPhone app and the push relay together. The iPhone app shows a push only if a broker of this version signed it.

The vault locks each time the broker stops: after an upgrade, a crash or a reboot. Run `agent-vault unlock`.

## Desktop app

A tray app for Windows. It shows each request in a card in the corner of the screen, with Approve and Deny, and it can unlock and lock the vault. It needs no open port.

1. Download `agent-vault.exe` from the newest GitHub release and start it. It installs itself for your user. Windows SmartScreen warns the first time, because the app has no code signature.
2. On the vault machine, run `agent-vault device add "Windows PC"`. It shows a ticket.
3. Paste the ticket into the app and press Continue. The app shows the vault fingerprint. Press Pair only if it is the same as the fingerprint that `agent-vault device add` shows.

- Enter approves the first request and Esc denies it. Ctrl+Alt+V opens the window.
- Approve and Enter work only after a request was in its place in the list for one second.
- The app updates itself from the broker when no request is open, and only to a build that is later than its own. You can turn this off in Settings.
- "Forget this vault" in Settings removes the pairing. `agent-vault device remove <name>` does the same from the vault machine.

Pair only a PC that you trust: a program that runs as you on that PC can approve requests.

## Commands

| Command | Action |
| --- | --- |
| `agent-vault login [server-url]` | Log in to Bitwarden and unlock the vault. |
| `agent-vault unlock` | Unlock the vault. |
| `agent-vault lock` | Lock the vault and remove all approvals. |
| `agent-vault revoke` | Remove all approvals. The vault stays unlocked. |
| `agent-vault status` | Show the vault state, the broker's fingerprint and the paired devices. |
| `agent-vault sync` | Get the newest items from Bitwarden. The broker also does this every 15 minutes. |
| `agent-vault history [n]` | Show the last `n` finished requests. |
| `agent-vault logs` | Follow the request log. It has sites and reasons, never passwords. |
| `agent-vault pending` | List password changes and TOTP keys that were not saved to Bitwarden. `show <id>` and `clear <id>` handle one. |
| `agent-vault device add [name]` | Show a ticket and the broker's fingerprint, to pair the iPhone app or the desktop app. |
| `agent-vault device list` | List the paired devices and the broker's fingerprint. |
| `agent-vault device remove <name>` | Remove a paired device. |
| `agent-vault github-token` | Save the GitHub token for the desktop builds. It warns if the token is not a fine-grained token. |
| `agent-vault desktop-update` | Get the newest desktop build from GitHub now. |
| `agent-vault register [server-url]` | Give the server your API key. Only if `login` fails and the server asks for it. |
| `agent-vault paths` | Show the files and sockets that the broker uses. |

## Settings

The broker reads these environment variables. The service sets none of them.

| Variable | Default | Use |
| --- | --- | --- |
| `AGENT_VAULT_PORT` | `8787` | The port on 127.0.0.1. |
| `AGENT_VAULT_GRANT_SECONDS` | `900` | How long an approval for a login or an identity lasts. |
| `AGENT_VAULT_PROMPT_SECONDS` | `180` | How long a prompt waits for you. |
| `AGENT_VAULT_WAIT_SECONDS` | `45` | How long one HTTP request waits before it answers 202. |
| `AGENT_VAULT_WRITE_SECONDS` | `1800` | How long a password change waits for confirm or cancel. |
| `AGENT_VAULT_DATA_DIR` | `~/.local/state/agent-vault` | The vault files, the history and the paired devices. |
| `AGENT_VAULT_STATE_DIR` | `<data dir>/pending` | Password changes that are not saved. |
| `AGENT_VAULT_GITHUB_TOKEN_FILE` | `~/.config/agent-vault/github-token` | The GitHub token. |
| `AGENT_VAULT_CONTROL_SOCKET` | `$XDG_RUNTIME_DIR/agent-vault/control.sock` | The socket for the commands. |
| `AGENT_VAULT_GITHUB_REPO` | `heditwo/agent-vault` | The repository with the desktop releases. |
| `AGENT_VAULT_RELAY` | The relay of the published iPhone app | The push relay for the iPhone app ([relay/README.md](relay/README.md)). `off` sends no pushes. |
| `AGENT_VAULT_GITHUB_API` | The real service | For a stand-in on this machine. |

`AGENT_VAULT_RELAY` and `AGENT_VAULT_GITHUB_API` must be `https://` addresses. The broker accepts `http://` only for 127.0.0.1, localhost and [::1].

The paths follow `XDG_STATE_HOME` and `XDG_CONFIG_HOME`. If you set those in your shell, set them for the systemd user manager too, so that the service and your commands use the same files.

## Agents

Use the MCP server only with a client that runs tools inside scripts, such as OpenCode with `"codemode": true`. Other clients put the tool result, and so your password, into the model context.

| Tool | Action |
| --- | --- |
| `get_login`, `get_card`, `get_identity` | Get an item after you approve. |
| `change_password`, `save_new_login` | Start a change. The broker makes the password. |
| `save_totp` | Start saving a TOTP key to a login. Returns the current code for the site. |
| `one_time_code` | Get the current code for a TOTP key that the agent has, or the accounts of a Google Authenticator export. No approval. |
| `confirm_write`, `cancel_write` | Save the change to Bitwarden, or drop it. |
| `status`, `revoke_approvals` | Show the vault state. Remove all approvals. |

The broker also has an HTTP API. See [docs/api.md](docs/api.md).

## Limits

- The repository has no automatic tests. CI checks the format, the lints and the advisory databases.
- The broker was tried with Vaultwarden. On bitwarden.com, one login with an emailed code worked by hand. bitwarden.eu is not tried.
- The broker accepts only `http` and `https` pages. A saved website with the match type "Regular expression" matches nothing.
- At most 3 prompts can be open for one agent session, and 8 in total. A request above this gets 429.
- Two-step login works with an authenticator app or with email codes. Security keys, Duo and YubiKey OTP do not work.
- After an agent has a password, the agent controls where it goes. Approve only requests that you expect.
- A card or an identity has no saved website. The site in the prompt is what the agent says.
- Each commit on `main` that changes the app reaches each paired PC with automatic updates on, and no person approves it.
- The Windows build on GitHub keeps compiled dependencies in a cache that each job on `main` can write, so code in one commit can change the app that a later commit builds.

## More

- [docs/security.md](docs/security.md): what the broker protects, and what it does not.
- [docs/api.md](docs/api.md): the HTTP API and the instructions for agents.
- [docs/development.md](docs/development.md): the source, the checks, the app's scenes and the measured numbers.
- [ios/README.md](ios/README.md): the iPhone app, and how to build it on Linux.
