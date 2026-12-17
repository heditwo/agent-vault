# Install the broker on macOS

You need macOS 13 or later, OpenCode, a browser, your own Bitwarden account and an iPhone. The universal release runs on Apple silicon and Intel Macs.

## Install a release

Download these two files from the same [GitHub release](https://github.com/heditwo/agent-vault/releases). Choose the newest tag that starts with `macos-v`. The release marked **Latest** is the Windows approval app. Save the files together in an empty directory.

- `agent-vault-macos-universal.tar.gz`
- `agent-vault-macos-universal.tar.gz.sha256`

In Terminal, go to that directory. Check the archive before you extract it:

```sh
shasum -a 256 -c agent-vault-macos-universal.tar.gz.sha256
```

Continue only if the result is `agent-vault-macos-universal.tar.gz: OK`. The archive puts its files directly in the current directory. Run the installer as your own user, without `sudo`:

```sh
tar -xzf agent-vault-macos-universal.tar.gz
./install.sh --binary ./agent-vaultd
```

## Build from source instead

Install the Xcode Command Line Tools (`xcode-select --install`) and [Rust with Cargo](https://rustup.rs/). Then run:

```sh
git clone https://github.com/heditwo/agent-vault.git
cd agent-vault
./install.sh
```

A source build lacks the [hardened runtime of the signed release](security.md).

## Check the installation

The installer starts the broker as a `launchd` user agent. It runs while you are logged in to your Mac. Check that the broker answers:

```sh
agent-vault status
```

If the shell cannot find `agent-vault`, add `export PATH="$HOME/.local/bin:$PATH"` to `~/.zprofile` and open a new Terminal window.

## Log in to Bitwarden

Run `agent-vault login` for bitwarden.com. For another server, give its URL, for example `agent-vault login https://vault.example.com`. Check the server name before you type your master password. Enter the email code if Bitwarden asks for one. Run `agent-vault status` to check that the vault is unlocked. You can ignore the GitHub token message. Only updates to the Windows approval app need that token.

## Pair your iPhone

1. Ask Hedi for a TestFlight invitation. Install TestFlight from the App Store. Open the invitation on your iPhone, accept it and install Agent Vault. Open the app and allow notifications.
2. To show a QR code, install `qrencode` first (`brew install qrencode` with Homebrew). You can also paste the ticket into the app.
3. On your Mac, run `agent-vault device add "iPhone"` and enter your master password. The ticket works once and expires after 10 minutes.
4. In the app, scan the QR code or paste the ticket and tap **Next**. Compare the fingerprint on the phone with the broker fingerprint in Terminal. **Tap Pair only if they match.**
5. Run `agent-vault device list` to check that the phone is paired. The broker uses the app's push relay by default.

## Connect OpenCode and your browser

Add `vault` to `mcp.servers` in `~/.config/opencode/opencode.json`. Keep your other settings and servers. For a new file, use:

```json
{
  "mcp": {
    "servers": {
      "vault": { "type": "remote", "url": "http://127.0.0.1:8787/mcp", "oauth": false, "codemode": true }
    }
  }
}
```

Install `browse` as its vendor says. Run `browse install -a opencode` and follow the instructions to connect the Chrome extension. Run `browse status` to check the connection. Restart OpenCode.

If the broker cannot find `browse`, run `command -v browse`. The `launchd` agent has a shorter `PATH` than Terminal. If the command gives an absolute path outside `~/.local/bin`, you can make a link with `ln -s "$(command -v browse)" ~/.local/bin/browse`.

## Try a sign-in

Choose a site where you have a saved Bitwarden login with the correct URL. Sign out of that site. Ask OpenCode: “Use browse and vault to sign me in to https://example.com.” Replace the example URL with the sign-in page.

Check the site, item and reason on your iPhone. Approve the request if they are correct. Check that the browser signs you in.

## Update or remove the broker

To update, repeat the release installation in a new directory. Each restart locks the vault. Run `agent-vault unlock` after a reboot, after an update or when you log back in to your Mac.

To see the broker log, run `agent-vault logs`. If the command is unavailable, open `~/Library/Logs/agent-vault.log`.

To remove the broker and keep your data, run `./install.sh --uninstall` from the directory where you extracted the release or built the broker. Remove `vault` from your OpenCode settings.

## For Hedi

1. On Linux, in a private directory outside the repository, make a key and a certificate signing request. Use your Apple Developer name and email address when OpenSSL asks.

   ```sh
   umask 077
   openssl req -new -newkey rsa:2048 -keyout developer.key -out developer.csr
   ```

2. At [Apple Developer](https://developer.apple.com/account/), open **Certificates, Identifiers & Profiles → Certificates → +**. Select **Developer ID Application**, upload `developer.csr` and download the certificate as `developer.cer`. Keep the key private.
3. Convert the certificate and key to PKCS#12. Set an export password. At the last prompt, enter that same export password.

   ```sh
   openssl x509 -inform DER -in developer.cer -out developer.pem
   curl -fsSLo g2.cer https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer
   openssl x509 -inform DER -in g2.cer -out g2.pem
   openssl pkcs12 -export -inkey developer.key -in developer.pem -certfile g2.pem -out developer.p12 \
     -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1
   base64 -w0 developer.p12 | gh secret set MACOS_DEVELOPER_ID_P12 -R heditwo/agent-vault
   gh secret set MACOS_DEVELOPER_ID_P12_PASSWORD -R heditwo/agent-vault
   ```

4. Push `macos` and check the build in GitHub Actions. After review, merge into `main`. The `macos` workflow signs and publishes only on `main`. It fails at signing if either new secret is missing. Notarization uses the existing `ASC_KEY_P8`. To run it by hand, select **Actions → macos → Run workflow → main**. Check the `macos-v` release and its checksum. Keep **Latest** for Windows. Make the repository public for downloads without a GitHub account.
5. In App Store Connect, open **Apps → Agent Vault → TestFlight → External Testing**. Add the iPhone build to a tester group. The first build needs Beta App Review for external testers. Invite your friend by email and send him this guide and the Mac release link.
