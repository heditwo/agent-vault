# Development

## Source

| Path | Contents |
| --- | --- |
| `src/` | The broker (`agent-vaultd`): Rust, axum, one thread. It also has the subcommands of `agent-vault`. |
| `src/platform/` | Memory protection, private files, default paths, terminal input, control transport, logs, signals and browser driver discovery. Linux and macOS share the Unix code. |
| `crates/rbw-windows` | The portable parts of the Bitwarden library. See [Update rbw](#update-rbw). |
| `crates/protocol` | The protocol between the broker and the desktop app. |
| `crates/client` | The connection of the desktop app and the iPhone app to the broker, without a window. |
| `desktop/` | The desktop app, made with [Rune](https://github.com/anomalyco/rune). |
| `ios/` | The iPhone app: SwiftUI on the same connection code, built on Linux with xtool. See [ios/README.md](../ios/README.md). |
| `agent-vault` | The Unix wrapper. The Windows installer writes `agent-vault.cmd`. Each runs the broker next to it. |
| `install.sh`, `install.ps1`, `agent-vault.service`, `dev.heditwo.agent-vault.plist` | User installation, the Windows task, the systemd unit and the launchd agent. Without systemd the installer prints the start command. |
| `.github/workflows` | `broker.yml` builds and tests on Linux x86_64, Linux aarch64 and Windows x86_64. It publishes `broker-v` releases from `main`. `macos.yml` builds and tests the Mac broker. On `main`, it also signs, notarizes and publishes the [universal release](macos.md#for-hedi). `desktop.yml` builds `agent-vault.exe` and publishes it as a release; it runs on a push to `main` and by hand. `ios.yml` builds the iPhone app and uploads it to TestFlight; the TestFlight job runs only for `main`. Dependabot (`.github/dependabot.yml`) opens a pull request for a security advisory in a lock file; no workflow fails on one. |

The broker's modules:

| Module | Contents |
| --- | --- |
| `http`, `mcp` | The ways in for programs. `http` serves only `/mcp` on 127.0.0.1. |
| `control`, `cli` | HTTP over the local socket or named pipe, and the subcommands that use it. The master password goes only here. |
| `secrets`, `writes` | Fill a login, a card or an identity. Change a password, save a new login, or save a TOTP key. No secret or identity value goes to the agent. |
| `fill`, `browse` | `browse` is the client for the `browse mcp` program, which the broker starts for each check and each fill. `fill` has the self-check of browse, the scripts, the origin rules, the fixed error codes and the scrub of results. |
| `codes` | The code for a TOTP key from the agent, and the accounts of a Google Authenticator export. |
| `approvals`, `prompt` | Who may get what, and the text that the person decides from. |
| `vault/` | The Bitwarden vault, on rbw's library: `store`, `server`, `items`, `limit`. |
| `devices`, `push`, `github` | The paired devices, the pushes to the iPhone app, and the desktop builds. |

The desktop app's modules:

| Module | Contents |
| --- | --- |
| `net` | Starts `crates/client` with the app's files, its name and its updater. |
| `shell` | The tray, the corner card, the notifications, the hotkey. |
| `wording` | The words for a request and for the state. |
| `state`, `ui` | What the window shows, and how. |
| `install`, `settings` | The install in `%LocalAppData%`, updates, and the saved settings. A file that the app cannot read is tried again up to 5 times, 40 ms apart; then, and for a file that it cannot parse, automatic updates and autostart stay off. The app writes the file through a temporary file and a rename. |

## Checks

Run the broker tests on the host platform:

```sh
cargo test --locked
```

Some of these tests run the fill scripts in `node`, and check that they parse and what they return. Without `node` in `PATH`, these tests return without a check. CI runs the broker tests on all three systems. The Mac and Windows jobs also start a staged broker and check the answer to `agent-vault status`. Only `desktop-v` tags can reach the desktop updater. Each broker release uses `--latest=false` so the GitHub latest release stays with the desktop app.

CI runs these checks, and you can run them before a commit:

```sh
cargo fmt --check && cargo clippy --locked --all-targets -- --deny warnings
cargo fmt --manifest-path desktop/Cargo.toml --check
cargo fmt --manifest-path ios/core/Cargo.toml --check
cargo clippy --locked --manifest-path ios/core/Cargo.toml --all-targets -- --deny warnings
shellcheck --exclude=SC2016 agent-vault install.sh
```

CI builds with Rust 1.100.1. To change the version, change `toolchain:` in each workflow.

Use `./install.sh --prefix DIR` or `.\install.ps1 -Prefix DIR` to stage the files without starting the broker or changing your services. Add `--binary PATH` or `-Binary PATH` to test an existing binary.

## Update rbw

The rbw library also builds Unix agent code that Windows cannot compile. The Windows dependency uses the same source for vault operations, without the Unix agent, file store or Diceware word list. Its license and import script are in `crates/rbw-windows`.

When you update rbw, update both version pins in `Cargo.toml`, the Windows crate manifest and the version and SHA-256 in `import.sh`. Use the checksum of the registry package in `Cargo.lock`. On Linux, run `sh crates/rbw-windows/import.sh /path/to/rbw-VERSION.crate` with the archive from the Cargo registry cache. Review the changes to the imported files and check both native builds.

## Live fill test

The checks above do not drive a browser. Three tests fill dummy values into a real browser tab, through `browse`. CI does not run them (`#[ignore]`). Start `browse` first: the relay and the Chrome extension must be connected. The tests print only codes.

Login test:

1. Open https://the-internet.herokuapp.com/login in a browse tab. Take an interactive snapshot. Note the tab and the refs of the username input, the password input and the Login button.
2. Make a token file with two lines of dummy values. Use a shell command, so that OpenCode does not record the values as a file write:

   ```sh
   printf 'user-%s\npass-%s\n' "$(openssl rand -hex 6)" "$(openssl rand -hex 6)" > /tmp/av-e2e-tokens
   ```

3. Run the test:

   ```sh
   AV_E2E_TAB=12 AV_E2E_USER_REF=e7 AV_E2E_PASS_REF=e8 AV_E2E_SUBMIT_REF=e9 AV_E2E_TOKEN_FILE=/tmp/av-e2e-tokens \
     cargo test live_fill -- --ignored --nocapture
   ```

| Variable | Use |
| --- | --- |
| `AV_E2E_TAB` | The tab of the login page. |
| `AV_E2E_USER_REF`, `AV_E2E_PASS_REF` | The refs of the username input and the password input. |
| `AV_E2E_SUBMIT_REF` | The ref of the Login button. The test needs it, also with `AV_E2E_KEEP`. |
| `AV_E2E_TOKEN_FILE` | The file with the two dummy values. |
| `AV_E2E_RO_TAB` | Not necessary. A tab that you opened with `tabs new` and `readOnly:true`. The test then checks `tab_read_only`. |
| `AV_E2E_KEEP` | Not necessary. Set it (any value) to skip the last case, which clicks the Login button. The page then stays on the login form. |

The test checks the fields without values, and then it tries a wrong site (`origin_mismatch`), a password into a text field (`not_a_password_field`), a ref that does not exist (`ref_not_found`), a button ref that is not a button (`not_a_button`) and a tab that does not exist (`tab_not_found`). With `AV_E2E_RO_TAB`, it also tries the read-only tab. Then it fills both fields, and checks that the reply has no dummy value. Last, it fills both fields again and clicks the Login button (`submitted=true`). The page leaves the login form, so load the page again before the next run.

Card test:

1. Open https://docs.stripe.com/payments/payment-element in a browse tab. Click Card first. Take an interactive snapshot. Note the tab and the refs of the card number, the expiry date and the security code. They are in a Stripe iframe.
2. Run the test. `AV_E2E_SITE` is the host name of the page. The test uses the public test card of Stripe.

   ```sh
   AV_E2E_TAB=12 AV_E2E_SITE=docs.stripe.com AV_E2E_NUMBER_REF=e20 AV_E2E_EXP_REF=e21 AV_E2E_CODE_REF=e22 \
     cargo test live_card -- --ignored --nocapture
   ```

The test tries the card with the wrong site (`origin_mismatch`), and then it fills the card on the right site. The top page must be the site. The Stripe frame (`https://js.stripe.com`) is an `https` frame without a port.

Identity test:

1. Open https://demoqa.com/automation-practice-form in a browse tab. Take an interactive snapshot. Note the tab and the refs of the first name, the last name, the email, the mobile number and the current address (a `textarea`).
2. Make a token file with 5 lines of dummy values: first name, last name, email, phone and address. The phone must have 10 digits, because the field has `maxlength` 10. Use a shell command, so that OpenCode does not record the values as a file write:

   ```sh
   printf 'First%s\nLast%s\nav-%s@example.com\n%s\nStreet %s\n' "$(openssl rand -hex 3)" "$(openssl rand -hex 3)" "$(openssl rand -hex 4)" "$(shuf -i 1000000000-9999999999 -n 1)" "$(openssl rand -hex 4)" > /tmp/av-e2e-tokens-identity
   ```

3. Run the test. `AV_E2E_SITE` is the host name of the page:

   ```sh
   AV_E2E_TAB=12 AV_E2E_SITE=demoqa.com AV_E2E_FIRST_REF=e10 AV_E2E_LAST_REF=e11 AV_E2E_EMAIL_REF=e12 \
     AV_E2E_PHONE_REF=e13 AV_E2E_ADDRESS_REF=e14 AV_E2E_TOKEN_FILE=/tmp/av-e2e-tokens-identity \
     cargo test live_identity -- --ignored --nocapture
   ```

The test tries the identity with the wrong site (`origin_mismatch`), and then it fills the form on the right site. It checks that the reply has no dummy value. It was run on 2026-12-08: the fill worked, there was no leak, and the `grep` checks below gave 0 for `opencode.db-wal`, the OpenCode logs, the browse directories and the journal.

After a run, look for the dummy values in the places where OpenCode and the broker keep text. The first three commands must show 0. The last command must show nothing (it lists only files with a match):

```sh
grep -a -c -F -f /tmp/av-e2e-tokens ~/.local/share/opencode/opencode.db-wal
cat ~/.local/share/opencode/log/* | grep -a -c -F -f /tmp/av-e2e-tokens
journalctl --user -u agent-vault | grep -a -c -F -f /tmp/av-e2e-tokens
grep -a -r -c -F -f /tmp/av-e2e-tokens ~/.local/state/browse ~/.local/share/browse | grep -v ':0$'
```

Use the other token file for the identity test. Then delete the token files.

## The app's scenes

To render a screen without a display:

```sh
cargo run --manifest-path desktop/Cargo.toml -- --snap pending.png --scene pending
```

| Scene | What it shows |
| --- | --- |
| `connecting` | The first try to reach the broker. |
| `setup`, `setup-error` | Not paired, and a ticket that the broker refused. |
| `setup-check`, `setup-bad-ticket` | The fingerprint check before the pairing, and a ticket that is not valid. |
| `empty`, `pending`, `pending-busy` | No open request, two, and two with an approval under way. |
| `pending-new`, `card-new` | A request that just came to its place: Approve waits. |
| `replace`, `card-replace` | A TOTP key that replaces the saved key, with its facts, for a site name of 64 characters. |
| `long` | The longest values that the broker sends, and a request from an older broker. |
| `offline`, `offline-forget` | The broker does not answer, and the question before the pairing is removed. |
| `update`, `update-installing` | An update is ready, and an update installs. |
| `locked`, `locked-typed`, `locked-error`, `locked-pending` | The vault is locked. |
| `logged-out` | The broker has no Bitwarden account. |
| `notice`, `notice-error` | The result of a command. |
| `history`, `history-empty` | The finished requests, and none. |
| `settings`, `settings-locked`, `settings-forget`, `settings-update`, `settings-unpaired` | Settings in each state. |
| `card`, `card-more`, `card-long` | The corner card, drawn in the window. |

Add `--theme light` for the light appearance, and `--script FILE.json --tree out.json` to press buttons and read the result.

## Desktop releases

- GitHub Actions builds `agent-vault.exe` for each commit on `main` that changes the app. A build with the cache takes a few minutes. Without the cache it takes about 20 minutes; the comment in `.github/workflows/desktop.yml` gives the numbers.
- Each build has its own release, tagged `desktop-v<version>-<commit time>-<commit>`. The commit time is in Unix seconds. Old releases stay. Delete them on GitHub when you do not need them.
- A release is marked as the newest only when no later commit on `main` changes the app. The brokers get only the newest release.
- The broker reads the newest release at start, every 6 hours, and with `agent-vault desktop-update`. It checks the SHA-256 before it serves the build. It refuses a tag without a commit time, and a release that is not later than the served build. It gives the size of the build with the hash.
- The apps check 20 seconds after start, every hour, and when the broker tells them.
- An app installs a build only when the size and the SHA-256 are the ones that the broker gave, and the size is at most 64 MiB. A larger build gives the message "The build on the vault machine is larger than this app installs." A build with a commit and no commit time takes no update. The desktop build stops when `AGENT_VAULT_COMMIT` is set without `AGENT_VAULT_COMMIT_TIME`.

## Performance

The broker waits for a person, so its own speed limits nothing. This is why it has one thread.

Measured on the release build, with 6 items on a local Vaultwarden (median of 200 runs):

| Command | Time |
| --- | --- |
| `agent-vault unlock` (PBKDF2, 100 000 iterations) | 15 ms |
| `agent-vault lock` | 3 ms |
| Memory | 23 MB |

A lookup decrypts the websites of each login, so its time grows with the number of logins. It is not measured with a large vault.

| Build | Time or size |
| --- | --- |
| Broker, clean, release | 103 s |
| Broker, after a change, release | 19 s |
| Broker binary | 23.6 MB |

The release profile has no link-time optimization. With it, a clean build took 262 s in place of 87 s, and no command was faster.
