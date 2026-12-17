# Security

The broker runs as you. Linux uses a systemd user service or a foreground process. macOS uses a launchd agent. Windows uses a logon task. It needs no root and no other user. This protects less than a broker that runs as a separate user would.

## Windows memory and control channel

Before it reads a secret, the broker sets a [process access list](https://learn.microsoft.com/windows/win32/procthread/process-security-and-access-rights). It grants the user and `OWNER RIGHTS` only limited queries, synchronization and termination. The owner does not get the usual right to rewrite the list. A normal new handle cannot read or write memory (`PROCESS_VM_READ`, `PROCESS_VM_WRITE`), duplicate handles, create threads or attach a debugger.

The broker sets [`SEM_NOGPFAULTERRORBOX`](https://learn.microsoft.com/windows/win32/api/errhandlingapi/nf-errhandlingapi-seterrormode) to suppress Windows Error Reporting on a crash. It also asks WER to omit the heap (`WER_FAULT_REPORTING_FLAG_NOHEAP`). Neither setting prevents [local dumps configured by an administrator](https://learn.microsoft.com/windows/win32/wer/collecting-user-mode-dumps). There is no guarantee that secrets stay out of the page file, hibernation file or system dumps.

The access list cannot revoke handles that already exist. For example, the process that starts the broker can keep a handle with full access. It does not protect against a debugger present at startup, a program with debug privilege, or an attacker who controls your account and can change the task or replace the executable.

The control pipe uses the Windows user SID in its default name. It rejects remote clients. Only that SID has access in the pipe's access list. The broker reserves the first instance and keeps an instance open between connections. The command checks the owner of the open pipe before it sends any data. Another program of the **same user** can still start a false pipe when the broker is stopped.

## What holds

The vault:

- The vault keys are only in the broker's memory. On Linux, the broker sets `PR_SET_DUMPABLE=0`, so other processes of the same user cannot read that memory through `/proc/PID/mem`, ptrace, gdb or a core dump. On macOS, the broker sets `RLIMIT_CORE` to zero to prevent core dumps and uses `ptrace(PT_DENY_ATTACH)` to stop a debugger from attaching. The signed release also uses the hardened runtime to block other programs of the same user from getting the task port with `task_for_pid`. A local Cargo build lacks this last protection. macOS can move memory to swap, which it encrypts.
- The broker stops at start if it cannot set the memory protections for its system, and so do the commands that hold the master password, an API key or the GitHub token in memory: `login`, `register`, `unlock`, `pending show`, `device add` and `github-token`. Each other command prints a warning and goes on.
- No file has the master password, the vault key unencrypted, a password, a TOTP key, a card number, a card code or an identity value in plain text. The files have the items as Bitwarden encrypts them, and the vault key encrypted with a key that only the master password gives. The pending files and `history.jsonl` hold the site, the item name and the username in plain text.
- The master password goes only to the local control channel or from a paired PC over its encrypted connection. It never goes to the MCP server, an argument or an environment variable. On Unix, the socket has mode 0600. The broker sets the mode of the socket's directory to 0700 only for its own directory: a real directory, owned by you, with the name `agent-vault`. An existing directory that `AGENT_VAULT_CONTROL_SOCKET` names keeps its mode; the broker creates a missing directory with mode 0700.
- After 5 wrong master passwords, each attempt must wait: 30 seconds, then twice as long each time, to a maximum of 10 minutes. The terminal and the paired PCs share this limit, so a paired device, or a local program, that sends wrong passwords can keep the wait at 10 minutes.
- A locked vault gives no item value and sends no prompt. A lock removes all approvals and ends all open prompts: the waiting requests get 503, and an answer after the lock gives no approval, also after the next unlock. A lock also ends each open password change and TOTP key: the plain secrets leave memory, and the broker refuses a fill or a save of that change with 409. The pending file keeps the secrets, encrypted with the vault key, so `agent-vault pending show` gives the new password after the next unlock, while the vault key stays the same. When such a change reaches its time, the broker sends the notice "The change of ITEM for HOST ended when the vault locked. Run 'agent-vault pending' to see it." to the paired iPhones that registered for pushes. The desktop app does not show it.
- A lock stops a fill that did not start. The broker checks the vault again right before it fills. A fill that already runs cannot be called back.
- The broker gives its data files mode 0600 on Unix and a protected access list for the current user on Windows. The broker replaces a file through a new temporary file, and that file does not follow a symbolic link. It refuses a type 2 encrypted value without its MAC, so a program cannot change a type 2 value in the cache without the vault key.
- On Linux without systemd, the broker has no service limit on memory or swap. The systemd service keeps the broker's memory out of swap and zswap, and writes no core dump (`MemorySwapMax=0`, `MemoryZSwapMax=0`, `LimitCORE=0`). It also holds the broker to 3 GiB of memory (`MemoryMax=3G`), so the kernel stops the broker, and not another program, when a peer or a server makes it use much memory.
- The broker refuses key derivation settings below the minimum of the official Bitwarden clients: PBKDF2 with 5 000 iterations, or Argon2id with 2 iterations, 16 MiB and 1 thread. A false server cannot make the master password cheap to guess. A saved login with settings below that minimum gets a text that names `agent-vault logout` and a new login. A lock that comes while an unlock runs stops that unlock: the vault stays locked. A sync that brings a new vault key does the same.
- The server URL must be `https`, or `http` for this machine only, with no user name, no password and no control character. A request to the server has a time limit: 30 seconds for the prelogin, the register and the email code, and 120 seconds for a sync. The answers that the broker reads itself (not the sync, which rbw reads) are limited to 16 MiB. The text of the server in an error has no control character and is cut at 300 characters.

Approvals:

- Only a paired device can approve: the iPhone app or the desktop app. The MCP tools have no way to approve.
- The iPhone app asks for Face ID or the passcode of the phone before each approval. The broker does not check this. A tap on a notification only opens the request: only an Approve button starts Face ID.
- An approval is for one agent session, one site (scheme and host), one vault item and what the prompt showed. For a change, it is also for the values that the change saves. It lasts 15 minutes for a login or an identity, and one use for a card.
- Two requests that show different prompts, or that save different things, never share a prompt or an approval. The reason is not part of this: a later request with another reason can use the approval of a login.
- A denial holds for 2 minutes for the same request: the same session, site, item and prompt. A lock or a revoke clears it. An expired prompt is not remembered, so an agent can ask again at once. A revoke removes every approval, and it clears the one-time answers that an earlier revoke left. A prompt that is open at the revoke still answers its waiting request once, and leaves no approval for a later request.
- A caller can have at most 3 open prompts, and the broker at most 8. A request above this gets 429. At most 4 checks before a prompt, or fills, run at the same time. A fifth check gets 429. A change or a new login takes a place only for its check before the prompt, and only when the request has a fill.
- A password change or a TOTP key can be confirmed only by the session that started it. Only that session can fill an open change into a page. Only one change or TOTP key is open for an item at a time, on any of its websites.
- The broker does not accept requests from web pages (`Origin` header) or requests with a foreign `Host` header.

What the broker gives and fills:

- The broker accepts only `http` and `https` URLs.
- The broker gives no password, no card, no identity value and no TOTP code of a login to the agent. It fills them into the agent's browser tab itself. See [How a fill works](#how-a-fill-works).
- For a login, the broker finds an item only if one of its saved websites covers the requested page. A saved `https` website, or one without a scheme, covers only `https` pages. A saved `http` website covers `http` and `https` pages. A website with another scheme (`androidapp://`, `iosapp://`) never matches a web page.
- The match type of a saved website counts. Domain (the default) covers the host and its subdomains: an item for `github.com` matches `gist.github.com`, and an item for `gist.github.com` does not match `github.com`. Domain ignores the port. The list of public suffixes is not part of this: a saved `github.io` covers `user.github.io`. For `localhost`, an IP address or a host with no dot, Domain needs the same host. Host needs the same host, and also the port when the text of the website names one, also the default port of its scheme (`https://example.com:443`). A website with no port covers any port. Exact needs the same URL. StartsWith needs a URL that starts with the website. Never and Regular expression match nothing. For a fill, see "Exact and StartsWith in a fill" below.
- For an identity, the broker fills only the title, the name, the email, the phone, the address and the username. It never fills and never gives the SSN, the passport number or the license number. An identity has no company field, because the Bitwarden library that the broker uses (rbw 1.15) has none. No identity value goes to the agent. The agent gets only the item name, the names of the fields that the broker filled and the origin of the page.
- An item with "Master password re-prompt" on is refused.
- The broker makes the password for a change or a new login, not the agent. It fills the password into the form and does not return it. It saves to Bitwarden only after the agent confirms that the site accepted it. The MCP tools have no way to delete items.
- `agent-vault pending show` is the only way to see the password of a change. It uses the control channel, needs the master password, and needs an unlocked vault. It cannot read a change from before a change of the vault key (see "Other limits").

Prompts:

- A prompt shows the agent that asks (the project folder and the end of the session ID), the owner of the site, the item and the reason.
- Each part has its own length limit, so a long value from the agent cannot push another part out. A long site name is cut at its start, because its end says who owns it.
- Text from an agent cannot hold line breaks, control characters, or characters that show nothing (format characters, default-ignorable characters and blank fillers). An emoji sequence shows as its separate parts. A name or user name for a new login must be plain: the broker refuses one with a line separator or another hidden character.
- A card shows only its last 4 digits.
- Facts that an approval gives beyond the item show on lines of their own, and an app never cuts them: the one-time codes of a login, the current password that a change fills, a TOTP key that replaces the saved key, a TOTP key saved with a new login, a page that is not encrypted (`http`), and the frames of a card or identity fill.
- A TOTP key that replaces a saved key has its own prompt title. The old key stays in the pending file until the change is saved.
- `change_password` does not accept a TOTP key. A key is saved only through `save_totp` or `save_new_login`, each with its own prompt.
- The apps keep the end of a long site name in view, and show the broker's fingerprint before they pair.
- `one_time_code` needs no approval, because it uses only the key that the agent sends. It does not read the vault.

## How a fill works

OpenCode saves the input of each nested tool call, the source of each code-mode script, the return value, and the diffs of file writes, in plain text in its session database. When a nested call fails, OpenCode also puts the call with its input into the model context. In the first design, `get_login` returned the password to the agent's script, and the script gave it to `tools.browse.fill`. So the password went to disk, and sometimes into the model context.

Now no secret is a tool input, a script text, a return value or an error text of the agent. The agent sends only the `tab`, the refs of the fields from its snapshot, and, if it wants, the ref of the submit button (`submit_ref`).

[browse](../README.md#install) is a separate program from another vendor. It has a relay (`browse serve`) and a Chrome extension. Each `browse mcp` process is a client of the relay. The broker starts its own `browse mcp` process for each check and each fill, calls its `execute` tool with the tab and a script, and stops the process. The program is `AGENT_VAULT_BROWSE`, else `browse` in `PATH` (an entry of `PATH` that is not an absolute path is ignored), else `~/.local/bin/browse`.

```mermaid
sequenceDiagram
    participant A as Agent
    participant B as agent-vaultd
    participant W as browse mcp (own process)
    participant P as Browser page
    participant H as Person
    A->>B: fill_login {url, reason, tab, refs, submit_ref}
    B->>W: Self-check (browser connected, canary)
    B->>W: Check script (no values)
    W->>P: Read each field and the submit button
    P-->>W: Tag, type, origins, visible
    W-->>B: What each element is
    B->>H: Approval prompt
    H-->>B: Approve
    B->>W: Fill script (holds the values)
    W->>P: Check and set each field, click submit
    W-->>B: Fixed codes
    B-->>A: {filled, submitted, page} or an error code
```

The steps:

1. **Self-check of browse.** Before the check, the broker asks `browse status` if a browser is connected. Then it runs a script that holds a random canary, and that throws and catches an error. Then it searches the `browse` state and data directories for the canary. On Unix these are `~/.local/state/browse` and `~/.local/share/browse` by default. On Windows the search includes `browse` under `%LOCALAPPDATA%`, `%APPDATA%`, the XDG directories and the `.local` state and share directories of the user profile. If it finds the canary, browse writes script text to disk. The result is `browse_unsafe`, the log has the event `browse_unsafe`, and the broker does not fill. The broker keeps the result for 10 minutes for each browse version, and it logs `browse_version` when the version changes. The reason: browse 0.0.x wrote the code of each `execute` to session journals, and browse updates itself, so a new version could do it again.
2. **Check, before the prompt.** A script without values reads each field, and the submit button if there is one: if the ref exists, its frame origin, the origins of the frames around it, its tag and type, if it is visible, and if it is enabled. It also reads the tab list of browse, to see if the tab is read-only. The broker checks this against the rules below. For a login, a card or an identity, the broker also checks, in its own memory, that each field has a value (`no_value`). It does not compare a value with the `maxlength` of its field here: the page can read that limit, and then learn the length of a secret with no prompt. `value_too_long` comes after the approval. The values never go to browse in this step. For a TOTP field, the broker uses a stand-in of 6 digits, because the code changes every 30 seconds. For a change or a new login, the check has no values, because the password does not exist yet. A wrong ref, a wrong page, a read-only tab or an empty value ends here, and it uses no approval.
3. **Approval.** The prompt is the same as for any other request. It shows the site of the request. For a card or an identity, this is the site that the top page must be on. An approval for an identity is for 15 minutes, for one session, one site and one item.
4. **Fill, after the approval.** The broker checks the fields again, now with the real values, also the `maxlength` of each field, and then sends one fill script. For each field, the script makes one `evaluate` call in the frame of the element. This one call checks the origins, the type, the visibility (`checkVisibility` with opacity, and a size of at least 4 px), `disabled`, `readOnly` and `maxlength`. It gives the field the focus, checks the type, the visibility, `disabled` and `readOnly` again, and then sets the value with the native setter and the `input` and `change` events. It then compares the value in the field with the value that it set. For a card number, an expiry date and a phone number, it compares only letters and digits, because sites add spaces, dashes and slashes. The script returns only a fixed code, never the value. Because check and set are one task of the page, no page script, no navigation and no agent tool can run between them.
5. **The mark.** browse ties a ref to the accessible name of a field, and some sites (Stripe, for example) change the name when the field gets a value. So each field that the script fills gets a random `data-agent-vault` attribute, and the script finds the field again by this mark, in the page and in its frames (to a depth of 3). A field in a deeper frame is refused, because the script cannot find it again. If a later field or the submit fails, the script tries to clear all fields that it filled. If all fields are filled, the script removes the marks (after the click, when a submit button was sent), and the fields keep their values. The page can see the attribute for a moment. It is random and it is not a secret.
6. **Submit.** If the agent sent `submit_ref`, the script clicks that button in the same `execute` call, right after it filled and verified all fields. So the page leaves the filled form at once. The button must be in an allowed origin, be a button (`button`, `input` of type `submit`, `button` or `image`, or an element with `role="button"`), be visible, and be enabled. The script checks this in step 2 and again just before the click. If the click fails, the script tries to clear the fields and the result is `submit_failed`. The result has `submitted`: `true` or `false`.

The scripts never throw. browse writes the text of each failed `execute` to its log on disk (`relay.log`), and the text of an error can hold text from the page, which can hold a value. So each call in a script is in `try` and `catch`, and the script returns only fixed codes. The result line of each script starts with a marker that is new for each call, so a line of another call, or text from the page, cannot be read as the result. The broker also scrubs the whole raw JSON-RPC response of browse, before it parses it, and it reads that response as JSON as well, so that it finds a secret with characters that JSON escapes: if the response holds a secret value, the broker does not read it, and the result is `fill_failed`.

Normally, only `value_too_long`, `no_matching_option`, `page_changed`, `fill_failed` and `submit_failed` come after the approval, because the check before the prompt does not compare a value with the `maxlength` of its field. If the page changes between the check and the fill, any code can come after the approval. For a change or a new login, the check before the prompt has no values, so `no_value` can also come after the approval. A card approval is then used. The fill script tries to clear the fields that it filled when it fails. The result has `filled` when a field can keep a value: when the clear had an error, when the script did not find the mark of a field that it filled, or when the fill of a field failed after the broker found its ref. A ref that does not exist gives `ref_not_found`, and the field is not in `filled`. When the broker does not know what the script did (a timeout, a lost connection, an answer that holds a secret or has no marker), the result lists every field that the call planned to fill.

Where a value may go:

| Fill | Rule |
| --- | --- |
| Login, change of a password | The URL of the top page must be covered by a website saved in the login, and it must be on the origin of the request: the same scheme and host, and the same port only when the request URL names a port that is not the default. The origin of the frame of each field, and of each frame between it and the top page, must be covered by a website saved in the login. The match rules are the same as in "What the broker gives and fills". A change keeps the list of websites that the item had when the change started. |
| New login | The origin of the request is the only website, with the match type Host: the same scheme and host, and the port of the request when it is not the default. An `https` request covers only `https` pages and frames. |
| Card | The URL of the top page must be covered by the approved site, with the match type Host: the same scheme and host, and any port. The frame of each field must be the top origin, or an `https` origin without a port. Each frame between it and the top page must be the top origin or the origin of the field's frame. The prompt shows the other frames, at most 3: `Card fields in: flex.cybersource.com`. The approval is for these frames only. |
| Identity | The same as a card. Payment providers put the billing address next to the card fields, in their own frame. The prompt shows the other frames, at most 3: `Address fields in: js.stripe.com`. The approval is for these frames only. |

A frame must have a known chain of parent origins (`ancestorOrigins`). A frame without a chain is refused. A sandboxed frame (origin `null`) is refused. A frame deeper than 3 is refused with `origin_mismatch`, because the clear of a failed fill searches frames only to that depth.

Exact and StartsWith in a fill:

- The broker always checks the whole URL of the top page with the real match rule. For Exact, the URL must be the saved URL. For StartsWith, the URL must start with the saved URL.
- A field in the top frame: the check script reads the URL of its document before any value is set. This URL must pass the real rule. In the fill, the same `evaluate` call that sets the value first compares the URL of the document with this URL, and stops with `page_changed` if it is different. So a page that goes to another path of the same site before the fill gets no value. The script also compares the URL of the tab with it before each field.
- A field in a subframe: the browser gives the broker only the origin of the frame, not its URL. So for a subframe, an Exact or StartsWith website covers only its own origin (scheme, host and port). The top page URL must still pass the real rule.
- Domain and Host need only the origin. With these match types, the broker does not compare URLs.

What each kind of value goes into:

| Value | Field |
| --- | --- |
| Password, old password, new password, repeated password | A visible `input` of type `password`, and no other field. |
| Username (login or identity) | An `input` of type `text`, `email`, `tel` or `search`. |
| TOTP code, card number, card code | An `input` of type `text`, `tel`, `number` or `password`. |
| Cardholder name | An `input` of type `text`. |
| Expiry month, expiry year, expiry (MM/YY) | A list (`select`), or an `input` of type `text`, `tel` or `number`. |
| Identity: title, names, email, phone, address, city, postal code | An `input` of type `text`, `email`, `tel` or `search`, or a `textarea`. |
| Identity: state, country | An `input` of the same types, or a list (`select`). Not a `textarea`. |

For a list, the broker matches the value with the value or the text of an option. The match is not case-sensitive, and an empty option never matches. An identity value never goes into a password input. The phone number is compared by letters and digits.

Each field must also be visible (shown, with opacity, and at least 4 px wide and high), enabled and not read-only, and the value must fit its `maxlength`.

Tabs: browse tabs that are read-only are refused (`tab_read_only`). The broker reads the flag from the tab list of browse. A tab that browse does not list gives `tab_not_found`.

Results:

- A fill that worked gives `filled` (the names of the fields), `submitted`, `page` (the origin of the top page) and `name` (the item name). For a login, it also gives `username`. A card or an identity result has no password, card number, card code or identity value.
- A fill that failed gives a fixed code, the step, the field, the ref and a hint. A failure before the approval has no item name. After an approval it also has `name`, and `username` for a login. It has `filled` when a field can keep a value: when the clear had an error, when the script did not find the mark of a field, or when the fill of a field failed after the broker found its ref. A ref that does not exist gives `ref_not_found`, and the field is not in `filled`. It lists every planned field when the broker does not know what the script did.
- A refused frame adds `frame`: its origin, cleaned and at most 200 characters. It comes from the page and is never a value.
- The code is one of `ref_not_found`, `ref_stale`, `not_a_password_field`, `not_a_text_field`, `not_a_button`, `field_hidden`, `page_not_rendering`, `field_disabled`, `value_too_long`, `no_matching_option`, `no_value`, `origin_mismatch`, `page_changed`, `tab_not_found`, `tab_read_only`, `submit_failed`, `browse_unavailable`, `browse_unsafe` or `fill_failed`. The step is `start`, `check`, `fill`, `verify`, `submit` or `result`.
- The broker never forwards text from browse. It sorts a browse error into a code.
- Scrubbing: before a result goes out, the broker looks in it for each secret value of the fill (a password, a TOTP code, a card number, a card code) and for each part of 8 characters of it. If it finds one, the result becomes only `{error: "fill_failed", step}`. A secret value of 3 characters or less, such as a card code of 3 digits, is not checked. A value of 4 to 8 characters is checked as a whole. For an identity, the values and the identity username are checked only when they have 8 characters or more, because shorter ones (a city, a first name) match too much other text. The broker adds the item name after the scrub: an identity item can be named after the person. The agent gets only the item name, the names of the filled fields and the origin of the page.
- The broker log has only events such as `filled` and `fill_failed`, with the code and the step, and `browse_version` and `browse_unsafe`. It has no value and no text from browse.

The agent can still read a filled field with `eval` when it sent no `submit_ref`, or before the page leaves the form. The instructions tell it never to read a value, and nothing prevents it. That is why the instructions say to send `submit_ref` each time.

The broker has no REST API, only the MCP server at `/mcp`. Any local program can reach `127.0.0.1:8787` with `fetch` or `curl`, so any agent can reach it, and "not reachable by agents" cannot be true for an HTTP route. A route that returns a value brings back the leak, and a second way in needs its own copy of each rule. One way in keeps one set of rules.

## What it does not protect

The broker's files and program belong to you, so every program that runs as you can change them. An agent that sets out to attack the machine can:

- Replace `agent-vaultd` or the `agent-vault` script, put a false one earlier in `PATH`, or change the systemd user unit, launchd agent or Windows task to start another program. It then gets the master password at the next unlock.
- Edit `devices.json` to pair a device of its own, and then approve its own requests.
- Replace the desktop build in the data directory. Paired apps with automatic updates on install it and run it.
- Read the Bitwarden refresh token in `session.json`, and with it change or delete vault items. It cannot read them.
- Guess your master password with no limit. `session.json` has the vault key, encrypted with a key that the master password gives. An agent can copy the file and try passwords on its own. A long master password that is not a known phrase is the only protection.
- Start the broker again to remove the limit on wrong passwords.
- Edit `devices.json` to point a phone's push address to another phone. The prompts then show on that phone, but only a paired device's key can answer them.
- Read the GitHub token, and with it read the private repository.
- Put a false `browse` at `~/.local/bin/browse` or earlier in `PATH`, or edit the unit, agent or task to set `AGENT_VAULT_BROWSE`. The broker then sends it the fill scripts, with the values, at the next fill.
- Start its own `browse mcp` client. It then reads and drives your browser with no help from agent-vault, and no approval.
- Put a false socket or pipe at the control address while the broker does not run. The next `agent-vault` command then talks to that program, and a command that needs the master password (for example `unlock`) gives it to that program. The `agent-vault` command starts `qrencode` from `PATH` to draw the pairing code, so a false `qrencode` also gets the ticket.

Such an agent can also read your SSH keys, your cloud credentials and your browser profiles, with or without agent-vault.

## Desktop updates

New desktop builds come without your approval:

- A paired app installs what the broker serves, if it matches the SHA-256 that the same broker gives, if its size is the size that the broker gives and at most 64 MiB, and if its commit time is later than the commit time of the installed build.
- The broker serves the GitHub release marked **Latest** only if its tag starts with `desktop-v`, if it matches the release's own `agent-vault.exe.sha256`, and if its commit time is later than the commit time of the served build.
- The release holds what GitHub Actions built from `main`. A release is marked as the newest only when no later commit on `main` changes the app.

So an older build cannot replace a newer one.

So each commit on `main` that changes the app reaches each paired PC. The hash checks find a damaged download, not a bad build. Turn off "Install updates automatically" in the app's Settings to start each update yourself.

The Windows desktop build keeps the compiled dependencies in a cache. Only the Windows job writes that cache, and only a later run of the Windows job restores it. Code that runs in that job, such as a build script, a procedural macro or a step, can save an entry that a later build restores. So code in one commit can change the app that a later commit builds, also after that commit is removed. The job runs on a push to `main` and by hand, never for a pull request. The broker check has its own cache on Linux, with another key. Broker release builds use separate jobs without this cache. The iPhone jobs and the relay job have no cache. Without the cache a build takes about 20 minutes; the comment in `.github/workflows/desktop.yml` gives the numbers.

The TestFlight job that holds the signing keys runs no build code from outside this repository: a job of its own, without secrets, builds the Rust core. Only `codesign` and `security` can use the distribution key.

## Paired PCs

- A click on Approve is enough. The broker accepts it only from a paired device, which proves itself with a key that it made when you paired.
- Approve and Enter work only after a request was in its place in the list for one second, and Enter ignores a key that is held down. So a request that takes the place of another one is not approved by accident.
- The app shows the vault fingerprint before it pairs, and in Settings. A ticket from another person pairs the app with that person's broker, which can then send the app a build and ask for the master password. Compare the fingerprint with the one that `agent-vault device add` shows.
- The app keeps that key in `%LocalAppData%\agent-vault\device.key`, which does not go to other PCs with a roaming profile. A program that can read it can approve requests as that device, and unlock the vault if it also knows the master password.
- The uninstall deletes the key, and tells the broker to remove the PC if the broker answers in 5 seconds.
- The broker can also pair a device with a passkey (Windows Hello or a security key), so that each approval needs a signature. The app does not use this yet.
- The broker gives 16 places to connections from devices that are already paired. A connection above 16 is refused at once. It gives 4 places to peers that are not paired: a new connection above 4 closes the oldest of those and takes its place, so an unpaired peer cannot keep the person's devices from pairing. A connection that pairs gives its unpaired place back, and it takes no paired place: only a later connection from that device takes one. Each connection has at most 8 request streams and no unidirectional stream, and the broker holds at most 1 MiB of received data for it.
- A peer that knows the broker's public key can open connections fast: the key is in each pairing ticket, and it is not a secret. A connection that pairs holds its place from the connect until the broker answers the pairing request, a part of a second (with a passkey, until the passkey ceremony ends), so a flood in that moment can close it. The app then shows an error, or the broker saved the device and the app did not get the answer. No device can pair without the ticket. If a pairing fails, run `agent-vault device add` again; `agent-vault device list` shows if the device is paired.
- A damaged `devices.json` changes nothing: a pairing, a push address change and a passkey update stop with an error, and the file stays as it is. A logout moves it aside. A device name is unique: a second device with the same name gets ` (2)`, ` (3)` and so on, and so do the names that the history uses for who answered (`phone`, `earlier approval`, `vault lock`). So `agent-vault device remove NAME` removes one device. A device that is removed, and a device that removes itself, ends the approvals that exist. The denials for 2 minutes stay, and the open prompts do not change.

## iPhone

- The iPhone keeps its device key in the keychain, only on that phone. No backup gets it, so a phone that a backup restores must pair again.
- The broker signs each push with its key. The phone shows only a push that the broker it is paired with signed, for the kind that it arrived as. It refuses an open request after its expiry, a notice that is older than 24 hours, and a notice that is more than one hour in the future.
- The phone makes a new push key at each pairing. A pairing does not stop when the app cannot save the new push key: the phone then uses the push key that it had, so a message for the key of the earlier pairing still opens. On a first pairing the phone has no key, and no push opens for it until a later start of the app can save one. The app does not make a keychain key that the file for the widget does not get.
- The notification and the Live Activity show the site, the item with the username, and the reason, also on the locked phone.
- The broker keeps at most 8 Live Activity tokens for one request, and at most 32 open passkey ceremonies of each kind. The app ends a Live Activity whose state it cannot check, when it has a push key. iOS does not start the app for a push that starts an activity, so a false card from the relay can stay until the next time that the app runs (iOS ends a Live Activity after 8 hours).
- A relay that answers 410 makes the broker forget a phone's push token until the app connects again.
- An iPhone app from before this format cannot read a push from this broker. It shows the text that the relay put in the push, and the request is still in the app.

## Other limits

- `rbw` 1.15 requires `rsa` 0.9, which has a [timing risk](https://rustsec.org/advisories/RUSTSEC-2023-0071.html). The fix requires 0.10. The broker uses the account's RSA private key only to decrypt Bitwarden organization keys (RSA-OAEP) at login and unlock, and for missing keys during sync while the vault is open. No MCP tool accepts an encrypted organization key or signs data with this key. A malicious Bitwarden server can supply encrypted keys, but it would also need to measure the time of many local decryptions. The broker sends no decryption result to the server.
- The session ID comes from the agent. It keeps different sessions apart, but a hostile local process can send the ID of another session. All requests without an OpenCode session ID share one scope, `mcp`.
- Cards and identities have no saved website. The broker checks that the top page is on the site that the agent names, which is what the agent says. The phone prompt shows this site. For a card, the top origin and each frame that the prompt shows can get the card. You decide from the prompt if a frame is a real payment provider. The same holds for an identity.
- A filled field is a normal field. The page, and the scripts in it (also scripts of third parties), can read its value. The broker cannot prevent this.
- The agent can read a filled field with `browse` while the page still shows the form: when it sent no `submit_ref`, or before the page leaves the form. A snapshot of a password input does not show the value, but `eval` can read it. The instructions tell the agent never to read a value, and nothing prevents it.
- After the fill, the page can put a value in its URL or in a dialog (`alert`). browse then shows this in the result of the agent's later tool calls (`navigate`, `snapshot`, dialog). This is inherent: a hostile page can send the value anywhere anyway. A dialog with the value can also make browse write the text to its log (`relay.log`).
- The `state` object of browse is shared between all clients, and the agent can read it. The broker never uses it.
- The old session journals of browse 0.0.x, in `~/.local/state/browse/sessions`, can hold the code of old `execute` calls. The broker does not read or delete them. You decide if you delete them.
- A browse update can change how browse handles scripts. The broker checks the canary at most every 10 minutes for each browse version, so a change between two checks is not seen. The check reads at most the last 32 MiB of a file, also when the file grows during the read, and it follows a symbolic link. It does not read a tree deeper than 6 directories. A file or a link that is gone when the search reaches it is clean. Each other error counts as found, so the check then refuses to fill. A browse directory that does not exist is clean.
- `browse` and its relay see the fill script, which holds the values, in memory. It was tested to write nothing to disk (browse 0.3.1), and the broker runs a canary self-check. But `browse` is outside the control of agent-vault, and a program of another vendor can change.
- A hostile local program can start its own `browse` client, and it then has the same view of the browser.
- Agents that run as you can read the GitHub token. Give it one repository and Contents: Read-only. `agent-vault github-token` warns when the token is not a fine-grained token.
- The fingerprint that the apps show has 64 bits of the broker key. A false broker must find a key that gives the same 64 bits, and not the whole key.
- The desktop app takes 21 packages from one fixed revision of <https://github.com/anomalyco/rune>: 13 Rune crates, and patches of winit, naga, wgpu-hal, accesskit_atspi_common, accesskit_macos, accesskit_windows, sctk-adwaita and parley_engine. Dependabot does not check them: the advisory databases cover only packages from crates.io.
- Without an approval, an agent can learn if a site has a login in the vault (404 or a prompt), and with `user`, if a login for the site has that username. It can also learn if the origin of a page is covered by a saved website of a login, because the fill checks that before its prompt. It can learn the names of the cards and identities. The broker offers archived items too, because rbw 1.15 does not read the archive flag. The broker does not read the "Default URI match detection" setting of the Bitwarden apps or the organization policy for it: a website with no match type uses Domain, and a new login is saved with no match type.
- The one-time code of a login comes from a second read of the item, after the approval. A sync in between can give the code of another key.
- The secrets of an unsaved change are encrypted with the vault key of the account. When that key changes, `agent-vault pending show` cannot decrypt an older pending file. The list still shows the site, the item and the user name. A lock and an unlock keep the key, and a logout and a login to the same account keep it too. A sync that brings a new account encryption key, and a login to another account, do not keep it.
- An approval is for the item, not for its values. After a sync, the broker fills a new password of the item under the same approval.
- `confirm_write` needs no fill before it: an agent can save a change that it never filled into a page.
- A server can send a new protected key at a sync. The broker saves it and locks the vault. A key that is wrong then looks like a wrong master password: the next unlock fails.

## What an agent can still get

No password, card number, card code or identity value goes to an agent. These are the paths where a caller that can reach the broker (the MCP server on `127.0.0.1`) still gets data of an item:

| Path | Data | Note |
| --- | --- | --- |
| `fill_login` | The `username` of the login, the item `name`, the origin of the top page (`page`). | After an approval. |
| `change_password`, `save_new_login` | `name` and `username` in the result. | After an approval. For a new login, the agent sent the username. |
| `save_totp`, `save_new_login` | `code`, the current code of a TOTP key. | The key came from the agent. |
| `one_time_code` | The code of a key that the agent sent. | It does not use the vault. |
| `fill_card`, `fill_identity` | The item `name`, the names of the filled fields, `page`. | An identity item can be named after the person. The broker does not scrub the name. |
| A 404 or 409 for a card or an identity | `available`, the names of the items. | Items with "Master password re-prompt" on are not listed. |
| A 404 for a login | Only that no login matches the site, or that no login for the site has that `user`. | An agent can also see a prompt, so it learns that a login exists. |

Not reachable by an agent:

- `agent-vault pending show` shows the password of a change. It uses the control channel, needs the master password, and needs an unlocked vault. It cannot read a change from before a change of the vault key.
- The prompt history. The MCP tools have no way to read it. A program of the same user can still read the files of the broker: see "What it does not protect".
- The broker and the apps connect through iroh, with the public relays and the address lookup of n0. n0 sees the IP addresses, the keys of the broker and the devices, and the time of each connection. The contents are encrypted between the two ends.
- The push relay ([relay/README.md](../relay/README.md)) sees each phone's push token, the broker's IP address and the time of each request. The broker encrypts each request for the phone's own key, so the relay and Apple do not see the site, the item or the reason. The relay accepts about 30 pushes a minute for each phone and about 120 for each sender address. Cloudflare counts these limits separately in each of its locations, so they are approximate, and a sender from many locations can go above them. The relay sends nothing when a limit is missing, and `/health` answers 503 then. Each request starts the Worker, also when the relay refuses it. The relay accepts only `application/json`, and it refuses a request from a web page (an `Origin` or a `Sec-Fetch-Mode` header) with 403. The app adds the Approve and Deny buttons; the relay does not. A relay can send a signed push again until the request expires, so a second notification or Live Activity can come; the broker accepts one answer for each request. It can also send a signed notice again for 24 hours.
- The control channel itself is reachable by any program of the user. It gives no value of an item that is in the vault, and it shows the passwords of an unsaved change only with the master password. This is what each route gives and does:

| Route | Gives or does | Needs the master password |
| --- | --- | --- |
| `GET /state` | The state, the account server and email, whether the login was refused, whether a GitHub token is saved, the fingerprint, and the names of the paired devices. | No |
| `POST /login`, `/register` | Logs in, or gives the server the API key of this broker. A login is for the same account when the email is the same, without case, and the server is the same server: the same scheme, host, port and path, and a final `/` does not count. `bitwarden.com` and `vault.bitwarden.com` are the same server. A login for another account is refused with 409. A lock that comes during a login saves the login and leaves the vault locked. | The password of that account |
| `POST /unlock` | Unlocks the vault, in the limit of wrong passwords. | Yes |
| `POST /lock`, `/sync`, `/revoke`, `/desktop-update` | Locks the vault, syncs, removes the approvals, gets the newest desktop build. | No |
| `POST /logout` | Waits for a save that runs, then forgets the account, removes each paired device and the pairing ticket (also when a later step fails), and moves a damaged `devices.json` to `devices.json.damaged`. It removes the session file first, then the item cache, then the account file. A saved-login file that it cannot remove locks the vault and keeps the account, and the error says what it already did. The command names the server that the account had. | No |
| `GET /pending` | The site, the item name, the username and the status of each unsaved change. | No |
| `POST /pending/show` | The old and the new password and the TOTP keys of a change. | Yes, and an unlocked vault |
| `POST /pending/clear` | Deletes unsaved changes. | No |
| `GET /devices` | The paired devices. | No |
| `POST /devices/add` | A ticket to pair a new device. | Yes |
| `POST /devices/remove` | Removes a device, and the approvals that exist. It keeps the denials for 2 minutes and does not change open prompts. | No |
