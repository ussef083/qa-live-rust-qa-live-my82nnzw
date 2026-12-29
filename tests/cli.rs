use std::process::Command;

fn assert_status_output(args: &[&str]) {
    let output = Command::new(env!("CARGO_BIN_EXE_qa-vault"))
        .args(args)
        .output()
        .expect("run qa-vault");
    assert!(output.status.success(), "status command failed: {:?}", output);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "locked: true\nusers: 0\nnotes: 0\n"
    );
}

#[test]
fn status_command_prints_vault_summary() {
    assert_status_output(&["status"]);
}

#[test]
fn status_flag_prints_vault_summary() {
    assert_status_output(&["--status"]);
}
