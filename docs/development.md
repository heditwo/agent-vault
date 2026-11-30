# Development

## Source

| Path | Contents |
| --- | --- |
| `src/` | The broker (`agent-vaultd`): Rust, axum, one thread. It also has the subcommands of `agent-vault`. |
| `crates/protocol` | The protocol between the broker and the desktop app. |
| `crates/client` | The connection of the desktop app and the iPhone app to the broker, without a window. |
| `desktop/` | The desktop app, made with [Rune](https://github.com/anomalyco/rune). |
| `ios/` | The iPhone app: SwiftUI on the same connection code, built on Linux with xtool. See [ios/README.md](../ios/README.md). |
| `agent-vault` | A short script that runs the `agent-vaultd` that is next to it. |
| `install.sh`, `agent-vault.service` | The install and the systemd user service. |
| `.github/workflows` | `broker.yml` runs the checks. `desktop.yml` builds `agent-vault.exe` and publishes it as a release. `ios.yml` builds the iPhone app and uploads it to TestFlight. `audit.yml` checks the lock files against the advisory databases each day. |

The broker's modules:

| Module | Contents |
| --- | --- |
| `http`, `mcp` | The ways in for programs. |
| `control`, `cli` | The control socket and the subcommands that use it. The master password goes only here. |
| `secrets`, `writes` | Read an item. Change a password, save a new login, or save a TOTP key. |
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
| `install`, `settings` | The install in `%LocalAppData%`, updates, and the saved settings. |

## Checks

The repository has no automatic tests. CI runs these checks, and you can run them before a commit:

```sh
cargo fmt --check && cargo clippy --locked --all-targets -- --deny warnings
cargo fmt --manifest-path desktop/Cargo.toml --check
cargo fmt --manifest-path ios/core/Cargo.toml --check
cargo clippy --locked --manifest-path ios/core/Cargo.toml --all-targets -- --deny warnings
shellcheck --exclude=SC2016 agent-vault install.sh
```

CI builds with Rust 1.100.1. To change the version, change `toolchain:` in each workflow.

`install.sh --prefix DIR` installs the files under `DIR` and starts nothing.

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

- GitHub Actions builds `agent-vault.exe` for each commit on `main` that changes the app. A build takes approximately 2 minutes, or 25 minutes when the dependencies changed.
- Each build has its own release, tagged `desktop-v<version>-<commit time>-<commit>`. The commit time is in Unix seconds. Old releases stay. Delete them on GitHub when you do not need them.
- A release is marked as the newest only when no later commit on `main` changes the app. The brokers get only the newest release.
- The broker reads the newest release at start, every 6 hours, and with `agent-vault desktop-update`. It checks the SHA-256 before it serves the build. It refuses a tag without a commit time, and a release that is not later than the served build.
- The apps check 20 seconds after start, every hour, and when the broker tells them.

## Performance

The broker waits for a person, so its own speed limits nothing. This is why it has one thread.

Measured on the release build, with 6 items on a local Vaultwarden (median of 200 requests):

| Request | Time |
| --- | --- |
| `/health`, an unknown route | 0.15 ms |
| `/secret`, no item matches | 0.16 ms |
| `agent-vault unlock` (PBKDF2, 100 000 iterations) | 15 ms |
| `agent-vault lock` | 3 ms |
| Memory | 23 MB |

A lookup decrypts the websites of each login, so its time grows with the number of logins. It is not measured with a large vault.

| Build | Time or size |
| --- | --- |
| Broker, clean, release | 103 s |
| Broker, after a change, release | 19 s |
| Broker binary | 23.6 MB |

The release profile has no link-time optimization. With it, a clean build took 262 s in place of 87 s, and no request was faster.
