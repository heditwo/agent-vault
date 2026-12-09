fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-env-changed=AGENT_VAULT_COMMIT");
    println!("cargo:rerun-if-env-changed=AGENT_VAULT_COMMIT_TIME");
    // `src/install.rs` reads it at compile time. A bad value must stop the build, not make an app
    // that takes any build as an update. A commit without its time must stop the build too: the
    // app then takes no build as an update.
    let commit = std::env::var("AGENT_VAULT_COMMIT").ok();
    let time = std::env::var("AGENT_VAULT_COMMIT_TIME").ok();
    if let Some(time) = &time {
        assert!(
            time.bytes().all(|b| b.is_ascii_digit()) && time.parse::<u64>().is_ok(),
            "AGENT_VAULT_COMMIT_TIME must be Unix seconds, not {time:?}"
        );
    }
    assert!(commit.is_none() || time.is_some(), "AGENT_VAULT_COMMIT_TIME is required when AGENT_VAULT_COMMIT is set");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // Windows looks for a DLL that is not a known system DLL first in the folder of the
    // executable. The person starts the app from Downloads, where any file can be: load DLLs
    // only from the system folder.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    let commit = commit.unwrap_or_else(|| "dev".into());
    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/icon.ico")
        .set("ProductName", "Agent Vault")
        .set("FileDescription", "Agent Vault")
        .set("CompanyName", "Agent Vault")
        .set("InternalName", "agent-vault")
        .set("OriginalFilename", "agent-vault.exe")
        .set("LegalCopyright", "Agent Vault")
        .set("ProductVersion", &format!("{} ({})", env!("CARGO_PKG_VERSION"), &commit[..commit.len().min(7)]));
    res.compile().expect("Windows resources");
}
