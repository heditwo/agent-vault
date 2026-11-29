# Development

## Source

| Path | Contents |
| --- | --- |
| `src/` | The broker (`agent-vaultd`): Rust, axum, one thread. It also has the subcommands of `agent-vault`. |
| `crates/protocol` | The protocol between the broker and the desktop app. |
| `crates/client` | The desktop app's connection to the broker, without a window. The app uses it, and the tests run it. |
| `desktop/` | The desktop app, made with [Rune](https://github.com/anomalyco/rune). |
| `ios/` | The iPhone app: SwiftUI on the same connection code, built on Linux with xtool. See [ios/README.md](../ios/README.md). |
| `tests/` | Tests that run the real broker against a real Vaultwarden server. |
| `agent-vault` | A short script that runs the `agent-vaultd` that is next to it. |
| `install.sh`, `agent-vault.service` | The install and the systemd user service. |
| `.github/workflows` | `broker.yml` runs the checks. `desktop.yml` builds `agent-vault.exe` and publishes it as a release. |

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

## Tests

```sh
cargo test
```

The tests need a Vaultwarden binary: `VAULTWARDEN_BIN`, or `vaultwarden` from `PATH`. On Arch Linux, `pacman -S vaultwarden`. On other systems, copy `/vaultwarden` out of the Docker image `vaultwarden/server:1.37.2-alpine`.

| File | What it runs |
| --- | --- |
| `tests/behavior.rs`, `tests/security.rs` | The real broker: the requests that an agent sends, what the phone showed, and what the agent got. |
| `tests/devices.rs` | The real broker, with the desktop protocol over iroh. |
| `tests/app.rs` | The desktop app's own connection code against the real broker. |
| `tests/updates.rs` | The real broker against a stand-in for GitHub's releases API. |
| `tests/first_run.rs` | The files that `install.sh --prefix` wrote. Runs only with `AGENT_VAULT_INSTALLED_BIN`. |
| `src/` | Small tests for rules that are pure functions. |

What is real and what is a stand-in:

| Part | In the tests |
| --- | --- |
| The broker | Real: the `agent-vaultd` binary. |
| The Bitwarden server | Real: Vaultwarden. |
| Bitwarden's cloud (new-device check) | A stand-in in front of Vaultwarden, written from Bitwarden's server source. |
| The iPhone | A stand-in: a paired device that answers over iroh, as the app does. |
| The push relay | A stand-in that keeps what the broker sends. |
| GitHub's releases API | A stand-in. |
| The desktop app's connection | Real code, with no relay: it connects on this machine. |
| The app's window, tray, corner card, notifications and installer | Not tested. Windows code is only compiled, on GitHub. |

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
| `empty`, `pending`, `pending-busy` | No open request, two, and two with an approval under way. |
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
- Each build has its own release, tagged `desktop-v<version>-<commit>`. Old releases stay. Delete them on GitHub when you do not need them.
- The broker reads the newest release at start, every 6 hours, and with `agent-vault desktop-update`. It checks the SHA-256 before it serves the build.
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
| The tests, after the build | 20 s to 40 s |

The release profile has no link-time optimization. With it, a clean build took 262 s in place of 87 s, and no request was faster.
