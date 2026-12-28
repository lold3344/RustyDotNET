use std::process::Command;

#[test]
fn version_json_reports_build_provenance_without_an_input_file() {
    let output = Command::new(env!("CARGO_BIN_EXE_rustydotnet"))
        .args(["version", "--json"])
        .output()
        .expect("run rustydotnet version");

    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["kind"], "provenance");
    assert_eq!(value["package_version"], env!("CARGO_PKG_VERSION"));
    assert!(
        value["revision"]
            .as_str()
            .is_some_and(|revision| !revision.is_empty())
    );
    assert!(matches!(
        value["dirty"].as_str(),
        Some("true" | "false" | "unknown")
    ));
}

#[test]
fn version_text_reports_build_provenance_without_an_input_file() {
    let output = Command::new(env!("CARGO_BIN_EXE_rustydotnet"))
        .arg("version")
        .output()
        .expect("run rustydotnet version");

    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("RustyDotNET"));
    assert!(text.contains("working tree dirty:"));
}
