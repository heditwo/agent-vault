fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-env-changed=AGENT_VAULT_COMMIT");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let commit = std::env::var("AGENT_VAULT_COMMIT").unwrap_or_else(|_| "dev".into());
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
