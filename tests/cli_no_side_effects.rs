use std::process::Command;

#[test]
fn metadata_and_invalid_invocations_never_boot_storage() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("opslink.toml");
    let storage = dir.path().join("empty");
    std::fs::write(
        &cfg,
        format!("[server]\ndata_dir={:?}\nbind=\"127.0.0.1:0\"\n", storage),
    )
    .unwrap();
    for args in [
        vec!["--version"],
        vec!["-V"],
        vec!["--help"],
        vec!["-h"],
        vec!["--unknown", "--healthcheck"],
        vec!["--config", "opslink.toml", "--serve"],
        vec!["--recover-admin", "extra"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_aegis-ssh"))
            .current_dir(dir.path())
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(output.status.success(), args.len() == 1);
        if args.len() == 1 {
            assert!(String::from_utf8_lossy(&output.stdout).contains(env!("CARGO_PKG_VERSION")))
        }
        assert!(!storage.exists());
    }
}
