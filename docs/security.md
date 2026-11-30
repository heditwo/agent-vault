# Security

The broker runs as you, as a systemd user service. It needs no root and no other user. This protects less than a broker that runs as a separate user would.

## What holds

The vault:

- The vault keys are only in the broker's memory. The broker sets `PR_SET_DUMPABLE=0`, so other processes of the same user cannot read that memory through `/proc/PID/mem`, ptrace, gdb or a core dump.
- No file has the master password, a key that is not encrypted, or a decrypted item. The files have the items as Bitwarden encrypts them, and the vault key encrypted with a key that only the master password gives.
- The master password goes only to the control socket (mode 0600, in a directory with mode 0700) or from a paired PC over its encrypted connection. It never goes to the HTTP API, an argument or an environment variable.
- After 5 wrong master passwords, each attempt must wait: 30 seconds, then twice as long each time, to a maximum of 10 minutes. The terminal and the paired PCs share this limit.
- A locked vault gives nothing and sends no prompt. A lock removes all approvals and ends all open prompts: the waiting requests get 503, and an answer after the lock gives nothing, also after the next unlock.
- The files that the broker writes have mode 0600.
- The service keeps the broker's memory out of swap and zswap, and writes no core dump (`MemorySwapMax=0`, `MemoryZSwapMax=0`, `LimitCORE=0`).

Approvals:

- Only a paired device can approve: the iPhone app or the desktop app. The HTTP API and the MCP tools have no way to approve.
- The iPhone app asks for Face ID before each approval. The broker does not check this. A tap on a notification only opens the request: only an Approve button starts Face ID.
- An approval is for one agent session, one site (scheme and host), one vault item and what the prompt showed. For a change, it is also for the values that the change saves. It lasts 15 minutes for a login or an identity, and one use for a card.
- Two requests that show different prompts, or that save different things, never share a prompt or an approval. The reason is not part of this: a later request with another reason can use the approval of a login.
- A caller can have at most 3 open prompts, and the broker at most 8. A request above this gets 429.
- A password change or a TOTP key can be confirmed only by the session that started it.
- The broker does not accept requests from web pages (`Origin` header) or requests with a foreign `Host` header.

What the broker gives:

- The broker accepts only `http` and `https` URLs.
- For a login, the broker returns an item only if one of its saved websites covers the requested page. A saved `https` website, or one without a scheme, covers only `https` pages. A saved `http` website covers `http` and `https` pages. A website with another scheme (`androidapp://`, `iosapp://`) never matches a web page.
- The match type of a saved website counts. Domain (the default) covers the host and its subdomains: an item for `github.com` matches `gist.github.com`, and an item for `gist.github.com` does not match `github.com`. Host needs the same host, and the same port when the website has one. Exact needs the same URL. StartsWith needs a URL that starts with the website. Never and Regular expression match nothing.
- For an identity, the broker gives only the name, email, phone and address. It never gives the SSN, passport number or license number.
- An item with "Master password re-prompt" on is refused.
- The broker makes the password for a change or a new login, not the agent. It saves to Bitwarden only after the agent confirms that the site accepted it. The API has no way to delete items.

Prompts:

- A prompt shows the agent that asks (the project folder and the end of the session ID), the owner of the site, the item and the reason.
- Each part has its own length limit, so a long value from the agent cannot push another part out. A long site name is cut at its start, because its end says who owns it.
- Text from an agent cannot hold line breaks, control characters, or characters that show nothing (format characters, default-ignorable characters and blank fillers). An emoji sequence shows as its separate parts.
- A card shows only its last 4 digits.
- Facts that an approval gives beyond the item show on lines of their own, and an app never cuts them: the one-time codes of a login, a TOTP key that replaces the saved key, a TOTP key saved with a new login, and a page that is not encrypted (`http`).
- A TOTP key that replaces a saved key has its own prompt title. The old key stays in the pending file until the change is saved.
- `/change` does not accept a TOTP key. A key is saved only through `/totp` or `/create`, each with its own prompt.
- The apps keep the end of a long site name in view, and show the broker's fingerprint before they pair.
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

- A paired app installs what the broker serves, if it matches the SHA-256 that the same broker gives, and if its commit time is later than the commit time of the installed build.
- The broker serves what the newest GitHub release holds, if it matches the release's own `agent-vault.exe.sha256`, and if its commit time is later than the commit time of the served build.
- The release holds what GitHub Actions built from `main`. A release is marked as the newest only when no later commit on `main` changes the app.

So an older build cannot replace a newer one.

So each commit on `main` that changes the app reaches each paired PC. The hash checks find a damaged download, not a bad build. Turn off "Install updates automatically" in the app's Settings to start each update yourself.

The Windows build keeps the compiled dependencies in a cache. Each job that runs on `main` can write to that cache: the broker checks, the two iPhone jobs, the audit and the Windows build. Code that runs in one of these jobs, such as a build script, a procedural macro or a step, can save an entry that a later Windows build restores. So code in one commit can change the app that a later commit builds, also after that commit is removed. A pull request writes only to its own cache, which `main` does not read. Without the cache a build takes 21 minutes.

The TestFlight job that holds the signing keys runs no build code from outside this repository: a job of its own, without secrets, builds the Rust core. Only `codesign` and `security` can use the distribution key.

## Paired PCs

- A click on Approve is enough. The broker accepts it only from a paired device, which proves itself with a key that it made when you paired.
- Approve and Enter work only after a request was in its place in the list for one second, and Enter ignores a key that is held down. So a request that takes the place of another one is not approved by accident.
- The app shows the vault fingerprint before it pairs, and in Settings. A ticket from another person pairs the app with that person's broker, which can then send the app a build and ask for the master password. Compare the fingerprint with the one that `agent-vault device add` shows.
- The app keeps that key in `%LocalAppData%\agent-vault\device.key`, which does not go to other PCs with a roaming profile. A program that can read it can approve requests as that device, and unlock the vault if it also knows the master password.
- The uninstall deletes the key, and tells the broker to remove the PC if the broker answers in 5 seconds.
- The broker can also pair a device with a passkey (Windows Hello or a security key), so that each approval needs a signature. The app does not use this yet.

## iPhone

- The iPhone keeps its device key in the keychain, only on that phone. No backup gets it, so a phone that a backup restores must pair again.
- The broker signs each push with its key. The phone shows only a push that the broker it is paired with signed, for the kind that it arrived as. It refuses an open request after its expiry and a notice that is older than 24 hours.
- The phone makes a new push key at each pairing.
- An iPhone app from before this format cannot read a push from this broker. It shows the relay's fixed text, and the request is still in the app.

## Other limits

- The session ID comes from the agent. It keeps different sessions apart, but a hostile local process can send the ID of another session. Through the HTTP API, all requests share one scope.
- Cards and identities have no saved website. The broker cannot make sure that the agent uses the card on the site that it names.
- After the agent has the password, the agent controls where it goes.
- Agents that run as you can read the GitHub token. Give it one repository and Contents: Read-only. `agent-vault github-token` warns when the token is not a fine-grained token.
- Without an approval, an agent can learn if a site has a login in the vault (404 or a prompt), and the names of the cards and identities.
- The broker and the apps connect through iroh, with the public relays and the address lookup of n0. n0 sees the IP addresses, the keys of the broker and the devices, and the time of each connection. The contents are encrypted between the two ends.
- The push relay ([relay/README.md](../relay/README.md)) sees each phone's push token, the broker's IP address and the time of each request. The broker encrypts each request for the phone's own key, so the relay and Apple do not see the site, the item or the reason. The relay accepts 30 pushes a minute for each phone and 120 for each sender address, and sends nothing when a limit is missing.
