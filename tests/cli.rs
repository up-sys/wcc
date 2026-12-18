use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

fn wcc(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wcc"))
        .args(args)
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn help_version_and_empty_invocation() {
    for alias in ["-?", "-h", "--help"] {
        let output = wcc(&[alias]);
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains("wcc [<urls>...] [options]"));
        assert!(help.contains("--fail-on-error"));
    }
    let version = wcc(&["--version"]);
    assert!(version.status.success());
    assert!(
        String::from_utf8(version.stdout)
            .unwrap()
            .starts_with(env!("CARGO_PKG_VERSION"))
    );
    let empty = wcc(&[]);
    assert_eq!(empty.status.code(), Some(1));
    assert!(stderr(&empty).starts_with("Nothing to do."));
}

#[test]
fn rejects_invalid_url_before_opening_the_file() {
    let output = wcc(&["file:///tmp/invalid", "--file", "missing"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stderr(&output).trim(), "Invalid URL in argument 1.");
}

#[test]
fn validates_file_targets_and_reports_original_line_numbers() {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    struct File(PathBuf);
    impl Drop for File {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let path =
        File(std::env::temp_dir().join(format!("wcc-test-{}-{unique}.txt", std::process::id())));
    fs::write(
        &path.0,
        "\u{feff} \r\n HTTP://Example.COM:8443/KeepCase\r\nftp://invalid.example",
    )
    .unwrap();
    let output = wcc(&["--file", path.0.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("line 3."));
}

#[test]
fn out_of_range_days_reports_a_parse_error() {
    let output = wcc(&["localhost", "-d", "2147483648"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("2147483648"));
}
