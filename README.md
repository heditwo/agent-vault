# agent-vault

A local password broker for AI agents. An agent asks for a password, you approve or deny on your iPhone (Hark Live Activity), and the broker gives the password only after you approve.

```mermaid
sequenceDiagram
    participant A as Agent (code mode)
    participant B as agent-vault (user agent-vault)
    participant R as rbw-agent (user agent-vault)
    participant H as Hark (iPhone)
    participant P as Browser page
    A->>B: POST /secret {url, reason}
    B->>R: rbw get --raw url
    B->>H: Approval prompt (Live Activity)
    H-->>B: Approve
    B-->>A: {username, password}
    A->>P: browse.fill (the model does not see the values)
```

## Source

| Path | Contents |
| --- | --- |
| `src/main.rs` | The broker (`agent-vaultd`): Rust, axum, one thread. |
| `agent-vault` | The command to set up, unlock, lock, and read logs. |
| `agent-vault.service` | The systemd service. It runs as the user `agent-vault`. |
| `install.sh` | Builds the broker and installs all the files. |

Run `cargo test` to test the site match rules.

## Why it is safe enough

- The broker and the vault run as a separate system user, `agent-vault`. Your agents run as `hedi`, so they cannot read the vault files, the rbw keys in memory, or the Hark token.
- Only a person can answer a Hark prompt. The agent cannot approve its own request.
- An approval is for one site and one vault entry, for 15 minutes.
- The broker returns an entry only if one of its saved websites matches the requested site.
- The broker does not accept requests from web pages (`Origin` header) or requests with a foreign `Host` header.

Limits:

- During the 15-minute approval, any local process that asks for the same site gets the password without a new prompt.
- After the agent has the password, the agent controls where it goes. Approve only requests that you expect.
- If an agent can use `sudo` without a password, this separation does not protect you.

## Install

1. Build the broker and install it with the service. This needs `cargo`:

   ```sh
   ~/Work/personal/agent-vault/install.sh
   ```

   The script builds `target/release/agent-vaultd` as your user, then uses `sudo` to install it. To install a changed version, run the script again. It restarts the broker, and the vault stays unlocked.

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

   This opens hark.fyi in your browser. Sign in and approve the connection "Agent Vault". It asks only for `notifications:send`, `interactions:create` and `interactions:read`, and it expires after 90 days. The token goes directly to `/etc/agent-vault/hark-token`. It is in a temporary file for some seconds only.

   Do not use your normal `harkctl auth login` token. It is in your home directory, where agents can read it.

   To renew the token, run `agent-vault hark-token` again. To revoke it, remove "Agent Vault" from the Services list in the Hark dashboard.

4. Unlock the vault:

   ```sh
   agent-vault unlock
   ```

   The vault stays unlocked for 12 hours. Unlock it again after a reboot.

## Commands

| Command | Action |
| --- | --- |
| `agent-vault unlock` | Unlock the vault. |
| `agent-vault lock` | Lock the vault and remove all approvals. |
| `agent-vault revoke` | Remove all approvals. The vault stays unlocked. |
| `agent-vault status` | Show the service and vault state. |
| `agent-vault logs` | Follow the request log (sites and reasons, never passwords). |

## API

`POST http://127.0.0.1:8787/secret`

```json
{ "url": "https://github.com/login", "reason": "Sign in to check Actions", "user": "optional", "totp": false }
```

| Status | Meaning |
| --- | --- |
| 200 | Approved. Body: `{name, username, password, totp?}`. |
| 202 | Waiting for you. Send the same request again. |
| 403 | Denied, expired, or not delivered. |
| 404 | No entry matches the site. |
| 409 | Several entries match. Send `user`. |
| 503 | The vault is locked. |

## Instructions for agents

Add this to `~/.config/opencode/AGENTS.md`:

````markdown
## Passwords

- To sign in to a website in the browser, get the credentials from agent-vault inside one `execute` script, and fill them in the same script.
- Never return, print, or log the credentials. Return only a status such as "filled".
- Never call agent-vault with the shell (`curl`). Shell output goes into the conversation.
- Give a short, true reason. The user sees it on their phone.
- On 202, send the same request again. On 403, stop and tell the user. On 503, ask the user to run `agent-vault unlock`.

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
