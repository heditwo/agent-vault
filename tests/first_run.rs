//! The first run of a new person, with the installed files: the `agent-vault` script and the
//! `agent-vaultd` binary that `install.sh --prefix` wrote, and the user unit's own command line.
//! It runs only when `AGENT_VAULT_INSTALLED_BIN` names that directory.

mod common;

use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use common::vaultwarden::{Account, Server};

struct Installed {
    bin: PathBuf,
    home: PathBuf,
    port: u16,
}

impl Installed {
    /// Only what a login session gives: no `AGENT_VAULT_*` paths, so the defaults are in use.
    fn command(&self, program: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", self.home.join("run"))
            .env("AGENT_VAULT_PORT", self.port.to_string())
            .env("AGENT_VAULT_HARK_API", "http://127.0.0.1:9");
        command
    }

    fn script(&self, args: &[&str], stdin: &str) -> (bool, String) {
        use std::io::Write as _;
        let mut child = self
            .command(&self.bin.join("agent-vault"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the installed script runs");
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        let text = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        (output.status.success(), text)
    }
}

#[tokio::test]
async fn a_new_person_logs_in_and_unlocks_with_the_installed_files() {
    let Some(bin) = std::env::var_os("AGENT_VAULT_INSTALLED_BIN").map(PathBuf::from) else {
        eprintln!("skipped: set AGENT_VAULT_INSTALLED_BIN to the bin directory of 'install.sh --prefix'");
        return;
    };
    // A short name: the control socket in it must stay under 108 bytes (SUN_LEN).
    let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("f{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(home.join("run")).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let installed = Installed { bin, home: home.clone(), port };
    let server = Server::start();
    let account = Account::register(&server.url).await;
    account.seed().await;

    let broker =
        Running(installed.command(&installed.bin.join("agent-vaultd")).spawn().expect("the installed broker starts"));
    let http = reqwest::Client::new();
    let health = async || -> serde_json::Value {
        for _ in 0..200 {
            if let Ok(answer) = http.get(format!("http://127.0.0.1:{port}/health")).send().await {
                return answer.json().await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the installed broker did not answer");
    };

    let fresh = health().await;
    assert_eq!((&fresh["state"], &fresh["hark"]), (&"logged_out".into(), &false.into()), "{fresh}");
    let (_, status) = installed.script(&["status"], "");
    assert!(status.contains("agent-vault login"), "the status says what to do next: {status}");

    let input = format!("{}\n{}\n", account.email, account.password);
    let (ok, said) = installed.script(&["login", &server.url, "--password-stdin"], &input);
    assert!(ok, "login through the installed script: {said}");
    assert_eq!(health().await["state"], "unlocked");

    for file in ["account.json", "session.json", "vault-cache.json"] {
        let path = home.join(".local/state/agent-vault").join(file);
        assert!(path.exists(), "{file} is in the person's state directory");
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.windows(account.password.len()).any(|w| w == account.password.as_bytes()), "{file}");
    }
    assert!(home.join("run/agent-vault/control.sock").exists(), "the control socket is in the runtime directory");

    let (ok, said) = installed.script(&["lock"], "");
    assert!(ok && said.contains("locked"), "{said}");
    let (ok, said) = installed.script(&["unlock", "--password-stdin"], "not the master password\n");
    assert!(!ok && said.contains("master password is wrong"), "{said}");
    let (ok, said) = installed.script(&["unlock", "--password-stdin"], &format!("{}\n", account.password));
    assert!(ok, "{said}");

    // `--paste` reads the token at the terminal. Without a terminal, it reads this line.
    let (ok, said) = installed.script(&["hark-token", "--paste"], "hark_first_run\n");
    assert!(ok, "the Hark token is saved: {said}");
    assert_eq!(health().await["hark"], true, "the broker took the token without a restart");
    assert_eq!(health().await["state"], "unlocked", "and the vault stayed unlocked");

    let (ok, said) = installed.script(&["pending"], "");
    assert!(ok, "{said}");
    let (ok, said) = installed.script(&["device", "list"], "");
    assert!(ok && said.contains("No device"), "{said}");
    let (ok, said) = installed.script(&["history"], "");
    assert!(ok && said.contains("No history"), "{said}");

    drop(broker);
    let _ = std::fs::remove_dir_all(&home);
}

/// Stops the broker also when an assertion fails.
struct Running(std::process::Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
