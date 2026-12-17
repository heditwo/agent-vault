# agent-vault

A local password broker for AI agents. An agent asks to sign in to a site, you approve on your paired iPhone or Windows PC, and only then does the broker fill the password into the page. The agent never gets the password.

The broker holds your Bitwarden vault itself: an encrypted copy of the items on disk, and the keys only in memory. It also fills the page itself, through [browse](#install). So the password goes from the broker to the page, and not through the agent.

```mermaid
sequenceDiagram
    participant A as Agent
    participant B as agent-vaultd
    participant H as iPhone or paired PC
    participant P as Browser page
    A->>P: browse: navigate, snapshot
    A->>B: fill_login {url, reason, tab, refs, submit_ref}
    B->>P: Check the fields (browse, no values)
    B->>H: Approval prompt
    H-->>B: Approve
    B->>P: Fill the fields, click submit (browse)
    B-->>A: {filled: [username, password], submitted: true}
```

OpenCode saves the input of each tool call, the source of each script, and each result in plain text, and it can put a failed call with its input into the model context. So no secret is ever a tool input, a script text, a result or an error text.

## Security

- The vault keys are only in the broker's memory. The broker limits access to that memory. See the [limits on each system](docs/security.md).
- The master password goes only to the control channel or from a paired PC. It is in no file.
- A password, a card or an identity value never goes to the agent. The agent sends only the tab and the refs of the fields from its browse snapshot. The broker checks each field, fills it, and gives the agent no secret value.
- The broker fills a password only into a visible password input, and only on a site that the login is saved for: the top page must be on the origin of the request and on a saved website of the login, and each frame around the field must be on a saved website. A card or an identity goes only to a page on the site of the prompt, to frames of that site, and to the `https` frames that the prompt shows. The broker runs the checks before the prompt, so a wrong ref or a missing value does not use an approval. It checks the length of a value only after the approval, because the page can read the `maxlength` of a field.
- The broker clicks the submit button itself, in the same step as the fill, so the page leaves the filled form at once.
- Before it fills, the broker checks that `browse` does not write script text to disk. If it does, the broker does not fill.
- An approval is for one agent session, one site, one vault item and what the prompt showed. It lasts 15 minutes for a login or an identity, and one use for a card.
- A prompt shows who asks, the site, the item, the reason, and each fact that the approval gives beyond the item, for example the one-time codes.
- A locked vault gives no item value. A lock ends all open prompts and each open change, and it removes all approvals.

The broker runs as you, so a program that runs as you can replace its files. It protects you from an agent that is tricked or careless, not from one that attacks. Read [docs/security.md](docs/security.md) before you install it.

## Install

Run the broker on the computer that runs your browser. You need a Bitwarden account and the [iPhone app](ios/README.md) or the [Windows desktop app](#desktop-app) to approve requests. For a Mac and an iPhone, see the [step-by-step guide](docs/macos.md).

| System | How the broker starts | Control channel | Memory protection | `agent-vault logs` |
| --- | --- | --- | --- | --- |
| Linux with systemd | User service, `agent-vault.service` | Unix socket, mode 0600 | `PR_SET_DUMPABLE=0`, service limits on swap and core dumps | User journal |
| Other Linux | Run `~/.local/bin/agent-vaultd` or use OpenRC or runit | Unix socket, mode 0600 | `PR_SET_DUMPABLE=0` | `<data dir>/agent-vault.log` |
| macOS 13 or later | `launchd` agent at login | Unix socket, mode 0600 | `PT_DENY_ATTACH`, no core dumps, hardened runtime in the signed release | `~/Library/Logs/agent-vault.log` |
| Windows | Task Scheduler at logon, as your user | Local named pipe for your user SID | Process access list and limits on crash reporting | `<data dir>\agent-vault.log` |

For page fills, install `browse` from its vendor. Its relay (`browse serve`) and Chrome extension drive your browser. The broker starts its own `browse mcp` process for each check and each fill, and stops it at the end.

### Get the broker

On the [releases page](https://github.com/heditwo/agent-vault/releases), choose the newest `broker-v` release for Linux or Windows, or `macos-v` for Mac. **Latest** is for the Windows approval app. Download the archive and its `.sha256` file to an empty directory. Check the hash before you extract the archive.

- **Linux:** Use `agent-vault-linux-x86_64.tar.gz` or `agent-vault-linux-aarch64.tar.gz` as shown by `uname -m`. Run `sha256sum -c agent-vault-linux-*.tar.gz.sha256`. If it reports `OK`, run `tar -xzf agent-vault-linux-*.tar.gz`.
- **Mac:** Use `agent-vault-macos-universal.tar.gz`. Run `shasum -a 256 -c agent-vault-macos-universal.tar.gz.sha256`. If it reports `OK`, run `tar -xzf agent-vault-macos-universal.tar.gz`.
- **Windows x64:** Use `agent-vault-windows-x86_64.zip`. In PowerShell, run `Get-FileHash .\agent-vault-windows-x86_64.zip`. Compare the SHA-256 with the first word in the `.sha256` file. If they match, extract the ZIP and open PowerShell in the extracted directory.

To build from source instead, get the repository and install Rust with Cargo and a C compiler. On a Mac, install the Xcode Command Line Tools. On Windows, use the MSVC Rust toolchain and Visual Studio Build Tools with Desktop development with C++.

### Install and connect

1. Run the installer from the extracted directory or repository root as your own user, without administrator rights.

   | System | From a release | From source | Remove and keep your data |
   | --- | --- | --- | --- |
   | Linux or Mac | `./install.sh --binary ./agent-vaultd` | `./install.sh` | `./install.sh --uninstall` |
   | Windows PowerShell | `.\install.ps1 -Binary .\agent-vaultd.exe` | `.\install.ps1` | `.\install.ps1 -Uninstall` |

   Linux and Mac use `~/.local/bin`. Add it to `PATH`. The systemd and launchd installers use `curl` to check startup. Without systemd, start `~/.local/bin/agent-vaultd` and keep that terminal open. To start it automatically, use that command in an OpenRC or runit user service.

   On Windows, the installer adds `%LOCALAPPDATA%\agent-vault\bin` to your user `PATH`. Sign out and back in if other terminals cannot find `agent-vault`. If PowerShell blocks the downloaded script, check the hash and inspect the script before you run `Unblock-File .\install.ps1`. If you also use the Windows approval app, **update it to 0.5.1 or later before you uninstall it**. Older uninstallers delete the shared broker directories.

   Run `agent-vault status` to check the connection.

2. Log in to Bitwarden.

   ```sh
   agent-vault login                              # bitwarden.com
   agent-vault login https://vault.example.com    # a server of your own
   ```

   On bitwarden.com, the first login also asks for a code that Bitwarden sends to your email address. Before it asks for the master password, `login` prints the server that it uses. A login for another account is refused while an account is set up: run `agent-vault logout` first. After a logout, a `login` without a URL goes to the default cloud, so give the URL for another server.

3. Pair your iPhone or PC. Install `qrencode` to scan a QR code with the iPhone app, or paste the ticket into either app.

   ```sh
   agent-vault device add "iPhone"
   ```

   The command shows the fingerprint of the broker. The app shows the fingerprint of the ticket. Confirm in the app only if the two are the same.

4. Add `vault` to `mcp.servers` in `~/.config/opencode/opencode.json`. Keep your other settings.

   ```json
   {
     "mcp": {
       "servers": {
         "vault": { "type": "remote", "url": "http://127.0.0.1:8787/mcp", "oauth": false, "codemode": true }
       }
     }
   }
   ```

5. Run `browse install -a opencode` and connect the Chrome extension. Run `browse status` to check. Restart OpenCode. Ask it to sign in to a site with a saved login. Check the site and item on your phone or PC before you approve.

6. For the desktop app only: save a GitHub token, so that the broker gets new builds of the app. Make a fine-grained token for this repository only, with Contents: Read-only.

   ```sh
   agent-vault github-token
   ```

To upgrade, repeat the installation with the new archive or run `git pull` and repeat the source installation. Without a service manager, stop the old broker first and start the new one after the upgrade.

Update the broker, the iPhone app and the push relay together. The iPhone app shows a push only if a broker of this version signed it.

The vault locks each time the broker stops: after an upgrade, a crash or a reboot. Run `agent-vault unlock`.

## Desktop app

A tray app for Windows. It shows each request in a card in the corner of the screen, with Approve and Deny, and it can unlock and lock the vault. It needs no open port.

1. Download `agent-vault.exe` from the GitHub release marked **Latest** and start it. It installs itself for your user. Windows SmartScreen warns the first time, because the app has no code signature.
2. On the vault machine, run `agent-vault device add "Windows PC"`. It shows a ticket.
3. Paste the ticket into the app and press Continue. The app shows the vault fingerprint. Press Pair only if it is the same as the fingerprint that `agent-vault device add` shows.

- Enter approves the first request and Esc denies it. Ctrl+Alt+V opens the window.
- Approve and Enter work only after a request was in its place in the list for one second.
- The app updates itself from the broker when no request is open, and only to a build that is later than its own. You can turn this off in Settings. The app reads the settings file up to 5 times, 40 ms apart, before it gives up: a file that it still cannot read after that keeps automatic updates and autostart off, and a file that it cannot parse keeps them off at once.
- "Forget this vault" in Settings removes the pairing. `agent-vault device remove <name>` does the same from the vault machine.

Pair only a PC that you trust: a program that runs as you on that PC can approve requests.

## Commands

| Command | Action |
| --- | --- |
| `agent-vault login [server-url]` | Log in to Bitwarden and unlock the vault. It prints the server before it asks for the master password. A login for another account is refused. A lock that comes during the login leaves the vault locked, and the command says so. |
| `agent-vault unlock` | Unlock the vault. |
| `agent-vault lock` | Lock the vault, remove all approvals, and end the open prompts and changes. |
| `agent-vault logout [--discard]` | Forget the account and remove all paired devices. No master password. It refuses while unsaved changes exist, unless `--discard` deletes them. It waits for a save that runs. It removes each paired device and the pairing ticket, also when a later step fails, and it moves a damaged `devices.json` to `devices.json.damaged`. If it cannot remove a file of the saved login, the vault locks, the account stays, and the error says what it already did. For a server that is not the default cloud, the command says to run `agent-vault login` with the server URL, and it names the server that the account had. |
| `agent-vault revoke` | Remove all approvals, through the control channel. The vault stays unlocked. A prompt that is open at the revoke still answers its waiting request once. |
| `agent-vault status` | Show the vault state, the broker's fingerprint and the paired devices. |
| `agent-vault sync` | Get the newest items from Bitwarden. The broker also does this every 15 minutes. |
| `agent-vault history [n]` | Show the last `n` finished requests. |
| `agent-vault logs` | Follow the [request log for your system](#install). It has sites, reasons and fill results (`filled`, `fill_failed` with a code and a step), never values or text from browse. |
| `agent-vault pending` | List password changes and TOTP keys that were not saved to Bitwarden. `show <id>` and `clear <id>` handle one. `show` needs the master password and an unlocked vault, and it is the only way to see the password of a change; it cannot read an older change after the vault key changes. `clear` also ends the change in memory. |
| `agent-vault device add [name]` | Show a ticket and the broker's fingerprint, to pair the iPhone app or the desktop app. |
| `agent-vault device list` | List the paired devices and the broker's fingerprint. |
| `agent-vault device remove <name>` | Remove a paired device, and the approvals that exist. The denials for 2 minutes stay, and the open prompts do not change. |
| `agent-vault github-token` | Save the GitHub token for the desktop builds. It warns if the token is not a fine-grained token. |
| `agent-vault desktop-update` | Get the newest desktop build from GitHub now. |
| `agent-vault register [server-url]` | Give the server your API key. Only if `login` fails and the server asks for it. It prints the server first. |
| `agent-vault paths` | Show the paths, control channel and port. |

## Settings

The broker reads these environment variables. The service sets none of them.

| Variable | Default | Use |
| --- | --- | --- |
| `AGENT_VAULT_PORT` | `8787` | The port on 127.0.0.1. |
| `AGENT_VAULT_GRANT_SECONDS` | `900` | How long an approval for a login or an identity lasts. |
| `AGENT_VAULT_PROMPT_SECONDS` | `180` | How long a prompt waits for you. |
| `AGENT_VAULT_WAIT_SECONDS` | `45` | How long one wait for you lasts before the broker checks the approvals again. An MCP tool waits again until you answer or the prompt ends. |
| `AGENT_VAULT_WRITE_SECONDS` | `1800` | How long a password change waits for confirm or cancel. |
| `AGENT_VAULT_DATA_DIR` | `~/.local/state/agent-vault` or `%LOCALAPPDATA%\agent-vault` | The vault files, the history and the paired devices. |
| `AGENT_VAULT_STATE_DIR` | `<data dir>/pending` | Password changes that are not saved. |
| `AGENT_VAULT_GITHUB_TOKEN_FILE` | `~/.config/agent-vault/github-token` or `%APPDATA%\agent-vault\github-token` | The GitHub token. |
| `AGENT_VAULT_CONTROL_SOCKET` | `$XDG_RUNTIME_DIR/agent-vault/control.sock`, else `<data dir>/control.sock`; on Windows `\\.\pipe\agent-vault-<SID>` | The commands use a local pipe on Windows and a socket on Unix. The broker sets the mode of the socket's directory to 0700 only for its own directory (`agent-vault`); an existing directory with another name keeps its mode, and a missing one gets 0700. |
| `AGENT_VAULT_GITHUB_REPO` | `heditwo/agent-vault` | The repository with the desktop releases. |
| `AGENT_VAULT_RELAY` | The relay of the published iPhone app | The push relay for the iPhone app ([relay/README.md](relay/README.md)). `off` sends no pushes. |
| `AGENT_VAULT_GITHUB_API` | The real service | For a stand-in on this machine. |
| `AGENT_VAULT_BROWSE` | The first `browse` in `PATH`, else `~/.local/bin/browse` | The browser driver. On Windows the broker checks `PATHEXT` for `browse.exe`, `.com`, `.cmd` and `.bat`. |

`AGENT_VAULT_RELAY` and `AGENT_VAULT_GITHUB_API` must be `https://` addresses. The broker accepts `http://` only for 127.0.0.1, localhost and [::1].

On Unix the paths follow `XDG_STATE_HOME` and `XDG_CONFIG_HOME`. Use the same settings in your terminal and in the service, task or agent that starts the broker.

## Agents

The agent fills a page in this order:

1. `tools.browse.navigate` opens the page. It gives a `tab`.
2. `tools.browse.snapshot` (interactive) shows the fields. Each field has a ref, such as `e7`.
3. `tools.vault.fill_login({ url, reason, tab, username_ref, password_ref, totp_ref, submit_ref })` asks you, then fills the fields and clicks the button of `submit_ref`. The agent sends only the refs of fields that it can see now. `url` is the URL of the page that the tab shows: the top page must be on its origin. The same holds for `change_password` and `save_new_login`.

The agent sends `submit_ref` each time, so that the page leaves the filled form at once. For a card, it sends `submit_ref` only when you agreed to pay now. The agent must never read the value of a filled field. The instructions say this, and nothing prevents it.

For a sign-in with steps (Apple, Google, Microsoft), the agent calls `fill_login` again for each step, with only the field that is visible now. The approval of the login lasts 15 minutes, so you are not asked again. `totp_ref` fills the current TOTP code of the login.

`fill_card` works the same way for a payment card. Each approval is for one use, so the agent sends all card refs in one call. The card fields can be in the iframe of a payment provider.

`fill_identity` fills the title, the name, the email, the phone, the address and the username of an identity. The approval lasts 15 minutes. State and country can be lists.

| Tool | Action |
| --- | --- |
| `fill_login`, `fill_card`, `fill_identity` | Fill a login, a card or an identity (title, name, email, phone, address, username) into a browser tab after you approve. The result has no secret value: the names of the fields that the broker filled, `submitted`, the origin of the page and the item name (and the username, for a login). The agent sends the refs of the fields it wants filled. |
| `change_password`, `save_new_login` | Start a change. The broker makes the password and fills it into the form. |
| `fill_write` | Fill an open change into a form later, for example the next step of a form. Needs no new approval. |
| `save_totp` | Start saving a TOTP key to a login. Returns the current code for the site. |
| `one_time_code` | Get the current code for a TOTP key that the agent has, or the accounts of a Google Authenticator export. No approval. |
| `confirm_write`, `cancel_write` | Save the change to Bitwarden, or drop it. |
| `status`, `revoke_approvals` | Show the vault state. Remove all approvals. |

Only `save_totp` and `one_time_code` return a value, and it is a code for a key that the agent gave. Some results also have an item name or a login username. A client that does not run tools inside scripts puts these values into the model context. Use `"codemode": true` with OpenCode, and do not return these values from the script.

The broker has no REST API. Its only way in for agents is the MCP server at `http://127.0.0.1:8787/mcp`: any local program can reach 127.0.0.1, and one way in keeps one set of rules. See [docs/api.md](docs/api.md) for each tool.

## Limits

- Only the fill code has automatic tests (`src/fill.rs` and `src/browse.rs`): run `cargo test --locked`. Some of them need `node`; without it, they pass without a check. CI does not run the tests: it checks the format and the lints. Dependabot opens a pull request for a security advisory; no CI job fails on one.
- The broker was tried with Vaultwarden. On bitwarden.com, one login with an emailed code worked by hand. bitwarden.eu is not tried.
- The broker accepts only `http` and `https` pages. A saved website with the match type "Regular expression" matches nothing.
- At most 3 prompts can be open for one agent session, and 8 in total. A request above this gets 429. At most 4 checks before a prompt, or fills, run at the same time. A fifth check gets 429.
- Two-step login works with an authenticator app or with email codes. Security keys, Duo and YubiKey OTP do not work.
- The agent chooses which field gets a value. For a login, the broker accepts only a field on a site that the login is saved for, and the top page must also be on the origin of the request: the same scheme and host, and the same port only when the request URL names a port that is not the default. A card or an identity has no saved website. The top page must be the site in the prompt, which is what the agent says. For a card or an identity, a frame of that site or a frame that the prompt shows can get the values.
- An identity has no company field (the Bitwarden library has none). The broker never fills the SSN, the passport number or the license number.
- A filled field is not hidden from the page. The page, and the scripts in it, can read the value. The agent can also read it with `browse` while the page still shows the form: the instructions forbid this, but nothing prevents it.
- `browse` and its relay see the script that holds the values, in memory. It is not in a file, but `browse` is outside the control of agent-vault. See [docs/security.md](docs/security.md).
- Each commit on `main` that changes the app reaches each paired PC with automatic updates on, and no person approves it.
- The Windows desktop app build on GitHub keeps compiled dependencies in a cache that only the Windows job writes, and only a later run of that job restores. Code in one commit can change the app that a later commit builds.

## More

- [docs/security.md](docs/security.md): what the broker protects, and what it does not.
- [docs/api.md](docs/api.md): the MCP tools.
- [docs/development.md](docs/development.md): the source, the checks, the app's scenes and the measured numbers.
- [ios/README.md](ios/README.md): the iPhone app, and how to build it on Linux.
