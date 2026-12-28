use std::process::Command;

fn git_output(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
}

fn main() {
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=tests");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-env-changed=RUSTYDOTNET_SOURCE_REVISION");

    let revision = std::env::var("RUSTYDOTNET_SOURCE_REVISION")
        .ok()
        .or_else(|| git_output(&["rev-parse", "--verify", "HEAD"]))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());

    let dirty = if revision == "unknown" {
        "unknown"
    } else if git_output(&["status", "--porcelain"]).is_some_and(|status| status.is_empty()) {
        "false"
    } else {
        "true"
    };

    println!("cargo:rustc-env=RUSTYDOTNET_SOURCE_REVISION={revision}");
    println!("cargo:rustc-env=RUSTYDOTNET_SOURCE_DIRTY={dirty}");
}
