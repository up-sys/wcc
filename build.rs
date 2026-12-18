use std::{env, process::Command};

fn main() {
    println!("cargo:rerun-if-env-changed=WCC_RELEASE_VERSION");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/packed-refs");

    if let Some(reference) = git_output(&["symbolic-ref", "-q", "HEAD"]) {
        println!("cargo:rerun-if-changed=.git/{reference}");
    }

    let version =
        env::var("WCC_RELEASE_VERSION").unwrap_or_else(|_| env!("CARGO_PKG_VERSION").into());
    let revision = env::var("GITHUB_SHA")
        .ok()
        .or_else(|| git_output(&["rev-parse", "HEAD"]));
    let version = match revision {
        Some(revision) if !version.contains('+') => format!("{version}+{revision}"),
        _ => version,
    };
    println!("cargo:rustc-env=WCC_VERSION={version}");
}

fn git_output(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}
