# Security

The broker runs as you, as a systemd user service. It needs no root and no other user. This protects less than a broker that runs as a separate user would.

## What holds

The vault:

- The vault keys are only in the broker's memory. The broker sets `PR_SET_DUMPABLE=0`, so other processes of the same user cannot read that memory through `/proc/PID/mem`, ptrace, gdb or a core dump.
- No file has the master password, a key that is not encrypted, or a decrypted item. The files have the items as Bitwarden encrypts them, and the vault key encrypted with a key that only the master password gives.
- The master password goes only to the control socket (mode 0600, in a directory with mode 0700) or from a paired PC over its encrypted connection. It never goes to the HTTP API, an argument or an environment variable.
- After 5 wrong master passwords, each attempt must wait: 30 seconds, then twice as long each time, to a maximum of 10 minutes. The terminal and the paired PCs share this limit.
- A locked vault gives nothing and sends no prompt. A lock removes all approvals.
- The files that the broker writes have mode 0600.

Approvals:

- Only a paired device can approve: the iPhone app or the desktop app. The HTTP API and the MCP tools have no way to approve.
- The iPhone app asks for Face ID before each approval. The broker does not check this.
- An approval is for one agent session, one site and one vault item. It lasts 15 minutes for a login or an identity, and one use for a card.
- A password change or a TOTP key can be confirmed only by the session that started it.
- The broker does not accept requests from web pages (`Origin` header) or requests with a foreign `Host` header.

What the broker gives:

- For a login, the broker returns an item only if one of its saved websites is the requested site or a parent domain of it. An item for `github.com` matches `gist.github.com`. An item for `gist.github.com` does not match `github.com`.
- For an identity, the broker gives only the name, email, phone and address. It never gives the SSN, passport number or license number.
- An item with "Master password re-prompt" on is refused.
- The broker makes the password for a change or a new login, not the agent. It saves to Bitwarden only after the agent confirms that the site accepted it. The API has no way to delete items.

Prompts:

- A prompt shows the agent that asks (the project folder and the end of the session ID), the owner of the site, the item and the reason.
- Each part has its own length limit, so a long value from the agent cannot push another part out. A long site name is cut at its start, because its end says who owns it.
- Text from an agent cannot hold line breaks or control characters.
- A card shows only its last 4 digits.
- If a login has a one-time code, the prompt says so: the approval also covers the code.
- A TOTP key that replaces a saved key has its own prompt title. The old key stays in the pending file until the change is saved.
- `one_time_code` needs no approval, because it uses only the key that the agent sends. It does not read the vault.

## What it does not protect

The broker's files and program belong to you, so every program that runs as you can change them. An agent that sets out to attack the machine can:

- Replace `agent-vaultd` or the `agent-vault` script, or put a false one earlier in `PATH`. It then gets the master password at the next unlock.
- Edit `devices.json` to pair a device of its own, and then approve its own requests.
- Replace the desktop build in the data directory. Paired apps with automatic updates on install it and run it.
- Read the Bitwarden refresh token in `session.json`, and with it change or delete vault items. It cannot read them.
- Guess your master password with no limit. `session.json` has the vault key, encrypted with a key that the master password gives. An agent can copy the file and try passwords on its own. A long master password that is not a known phrase is the only protection.
- Start the broker again to remove the limit on wrong passwords.
- Edit `devices.json` to point a phone's push address to another phone. The prompts then show on that phone, but only a paired device's key can answer them.
- Read the GitHub token, and with it read the private repository.

Such an agent can also read your SSH keys, your cloud credentials and your browser profiles, with or without agent-vault.

## Desktop updates

New desktop builds come without your approval:

- A paired app installs what the broker serves, if it matches the SHA-256 that the same broker gives.
- The broker serves what the newest GitHub release holds, if it matches the release's own `agent-vault.exe.sha256`.
- The release holds what GitHub Actions built from `main`.

So each commit on `main` that changes the app reaches each paired PC. The hash checks find a damaged download, not a bad build. Turn off "Install updates automatically" in the app's Settings to start each update yourself.

The Windows build keeps the compiled dependencies in a cache. A build on `main` writes the cache and a later build reads it, so code in one commit can change the app that a later commit builds, also after that commit is removed. Without the cache a build takes 21 minutes.

## Paired PCs

- A click on Approve is enough. The broker accepts it only from a paired device, which proves itself with a key that it made when you paired.
- The app keeps that key in `%AppData%\agent-vault\device.key`. A program that can read it can approve requests as that device, and unlock the vault if it also knows the master password.
- The broker can also pair a device with a passkey (Windows Hello or a security key), so that each approval needs a signature. The app does not use this yet.

## Other limits

- The session ID comes from the agent. It keeps different sessions apart, but a hostile local process can send the ID of another session. Through the HTTP API, all requests share one scope.
- Cards and identities have no saved website. The broker cannot make sure that the agent uses the card on the site that it names.
- After the agent has the password, the agent controls where it goes.
- Agents that run as you can read the GitHub token. Give it one repository and Contents: Read-only.
- The push relay ([relay/README.md](../relay/README.md)) sees each phone's push token, the broker's IP address and the time of each request. The broker encrypts each request for the phone's own key, so the relay and Apple do not see the site, the item or the reason.
