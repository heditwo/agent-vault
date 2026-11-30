# API

The broker listens on `http://127.0.0.1:8787`. The MCP server at `/mcp` (Streamable HTTP) uses the same approvals and rules.

## Get an item

`POST /secret`

| Field | Use |
| --- | --- |
| `type` | `login` (default), `card` or `identity`. |
| `url` | The page where the values go: an `http` or `https` URL, or a host name, which gets `https://`. Required. |
| `reason` | A short reason. The person sees it. Required. The broker keeps the first 160 characters. |
| `name` | Card or identity: the item name. Not necessary if the vault has only one item of that type. |
| `user` | Login: the username, when several logins match the site. |
| `totp` | Login: `true` to also get the one-time code. |

```json
{ "url": "https://github.com/login", "reason": "Sign in to check Actions" }
{ "type": "card", "name": "Visa", "url": "https://shop.example/checkout", "reason": "Pay for order 123" }
{ "type": "identity", "url": "https://shop.example/checkout", "reason": "Fill the shipping address" }
```

| Status | Meaning |
| --- | --- |
| 200 | Approved. Login: `{name, username, password, totp?}`. Card: `{name, cardholder_name, brand, number, exp_month, exp_year, code}`. Identity: `{name, title, first_name, middle_name, last_name, email, phone, address1, address2, address3, city, state, postal_code, country, username}`. |
| 202 | Waiting for the person. Send the same request again. |
| 400 | The request is not valid. |
| 403 | Denied or expired. `status: "used"`: the one-use card approval was already used. Also: the request came from a web page, or the item has "Master password re-prompt" on. |
| 404 | No item matches. For cards and identities, `available` lists the item names. |
| 409 | Several items match. Send `user` or `name`. |
| 413 | The body is larger than 4 KiB. |
| 429 | Too many prompts wait for the person: 3 for one caller, or 8 in total. Wait for an answer, then send the request again. |
| 502 | The broker cannot read the item, or the Bitwarden server failed. |
| 503 | The vault is locked, the vault locked while the request waited, no Bitwarden account is set up, or no device is paired to approve. |

`GET /health` answers 200 while the broker runs: `{ok, unlocked, state}`. `state` is `logged_out`, `locked` or `unlocked`.

## Change a password or save a new login

```mermaid
sequenceDiagram
    participant A as Agent
    participant B as agent-vault
    participant H as Person
    participant S as Website
    participant V as Bitwarden server
    A->>B: POST /change {url, reason}
    B->>H: Approval prompt
    H-->>B: Approve
    B-->>A: {write_id, old_password, new_password}
    A->>S: Fill the change-password form
    alt The site accepted it
        A->>B: POST /confirm {write_id}
        B->>V: Save the item
    else The site refused it
        A->>B: POST /cancel {write_id}
    end
```

`POST /change` changes the password of a login. `POST /create` saves a new login. `POST /totp` saves a TOTP key to a login and keeps its password.

| Field | Use |
| --- | --- |
| `url` | The site: an `http` or `https` URL, or a host name. Required. |
| `reason` | A short reason. Required. |
| `user` | `/change`, `/totp`: the username, when several logins match. `/create`: the username of the new account. Required for `/create`. |
| `name` | `/create`: the item name. Default: the site host. |
| `length` | Password length, 12 to 128. Default: 24. |
| `symbols` | `false` if the site does not accept symbols. Default: `true`. |
| `totp` | `/create`, `/totp`: the TOTP key, an `otpauth://totp/` URL, a `steam://` URL or a base32 key. Required for `/totp`. `/change` refuses it with 400. |

- `/change` returns `{write_id, name, username, old_password, new_password, expires_in}`.
- `/create` returns `{write_id, name, username, password, code?, expires_in}`. `code` is the current code of `totp`.
- `/totp` returns `{write_id, name, username, code, expires_in}`. Give `code` to the site if it asks for one before it turns on two-step login.
- `POST /confirm {"write_id": "..."}` saves to Bitwarden. If the save fails, the answer is 502 with `saved: false`. While the vault is locked, the answer is 503 and the change stays open.
- `POST /cancel {"write_id": "..."}` does not save.
- The answer is 409 if the login exists (`/create`), or if a change or a TOTP key for the item is open.
- `/totp` replaces a key that the login has. The prompt then has the title "REPLACE" and the fact "Replaces the saved TOTP key.".
- An approval is for what its prompt showed and for the values that the change saves. A request with other values gets a prompt of its own.

A change is not lost:

- The broker writes each change to its `pending` directory before it returns the password.
- If the agent cancels, does not confirm within 30 minutes, or the save fails, the file stays. `agent-vault pending` shows it.
- Before it saves, the broker reads the item from the server again. It refuses the change if the password or the notes changed after the request. For a TOTP key, it also refuses if the saved key changed.
- A change keeps all other parts of the item: notes, fields, passkeys, attachments.

## Get a code for a TOTP key

`POST /code {"secret": "..."}` returns the current code for a key that the agent has. It needs no approval and does not use the vault, so it also works when the vault is locked.

- For an `otpauth://totp/` URL, a `steam://` URL or a base32 key, the answer is `{code, expires_in}`.
- For an `otpauth-migration://` URL (an export from Google Authenticator), the answer is `{accounts, skipped}`. Each account has `issuer`, `account`, `secret` (an `otpauth://totp/` URL to send to `/totp`), `code` and `expires_in`. HOTP accounts are in `skipped`, because Bitwarden cannot use them.
- The answer is 400 if the key is not valid. In an `otpauth://` URL, `digits` must be from 1 to 9 and `period` from 1 to 3600 seconds.

## MCP tools

| Tool | Secret | Action |
| --- | --- | --- |
| `get_login` | Yes | Username, password and optional one-time code for a site. |
| `get_card` | Yes | A card, for one use. |
| `get_identity` | Yes | Name, email, phone and address. |
| `change_password` | Yes | Start a password change. Returns `write_id`. |
| `save_new_login` | Yes | Start saving a new login, optionally with a TOTP key. Returns `write_id`. |
| `save_totp` | Yes | Start saving a TOTP key to a login. Returns `write_id` and the current code. |
| `one_time_code` | Yes | The current code for a TOTP key from the agent, or the accounts of a Google Authenticator export. No approval. |
| `confirm_write` | No | Save the change to Bitwarden. |
| `cancel_write` | No | Do not save the change. |
| `status` | No | Shows if the vault is unlocked. |
| `revoke_approvals` | No | Removes all approvals. |

Each tool waits until the person answers, so the agent needs no retry loop. Each result has `ok`. If `ok` is `false`, the result also has `status` and `error`.

The server sends its rules as MCP instructions, and OpenCode adds them to the system prompt.

## Instructions for agents that use the HTTP API

With the MCP server, the server's own instructions replace these. Add this to `~/.config/opencode/AGENTS.md`:

````markdown
## Passwords

- To sign in to a website in the browser, get the credentials from agent-vault inside one `execute` script, and fill them in the same script.
- Never return, print, or log the credentials. Return only a status such as "filled".
- Never call agent-vault with the shell (`curl`). Shell output goes into the conversation.
- Give a short, true reason. The user sees it on their phone.
- On 202, send the same request again. On 403, stop and tell the user. On 429, wait for the user to answer the open requests. On 503, ask the user to run `agent-vault unlock`.
- For payment and address forms, send `"type": "card"` or `"type": "identity"`, the checkout page URL, and `name` if several items exist. A card approval is for one use: get and fill the card in the same script, and do not ask again for the same payment.
- Card fields are often in a payment provider iframe. Use a frame selector, for example `iframe[title*="card"] >> frame >> [name="cardnumber"]`.
- To save a TOTP key to a login, for example when you turn on two-step login, use `POST /totp`. Enter the returned `code` on the site, then confirm only if the site accepted it.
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
