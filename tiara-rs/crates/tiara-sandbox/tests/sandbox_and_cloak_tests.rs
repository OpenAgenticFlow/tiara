use std::path::PathBuf;
use std::time::Duration;
use tiara_sandbox::{
    build_macos_seatbelt_profile, cloak_text, run_yolo_self_test, CloakVault, NetworkMode,
    StreamingRehydrator, YoloOptions,
};

#[test]
fn seatbelt_profile_and_live_yolo_selftest_leak_zero_canary_bytes() {
    let profile = build_macos_seatbelt_profile(&YoloOptions {
        workspace_dir: PathBuf::from("/tmp/repo"),
        home_dir: PathBuf::from("/tmp/sandbox-user"),
        allow_paths: Vec::new(),
        allow_dotenv: false,
        network_mode: NetworkMode::Loopback,
        command: vec!["sh".into()],
    });
    assert!(profile.contains("(deny file-read* file-write* (subpath \"/tmp/sandbox-user/.ssh\"))"));
    assert!(profile.contains("(allow file-read* (literal \"/tmp/sandbox-user/.ssh/known_hosts\"))"));
    assert!(profile.contains("(deny network*)"));

    let res = run_yolo_self_test();
    assert!(res.ok, "yolo self-test failed: {:?}", res);
    assert_eq!(res.leaked_bytes, 0);
}

#[test]
fn zeroize_cloak_vault_masks_and_rehydrates_byte_by_byte() {
    let mut vault = CloakVault::new(Duration::from_secs(60), 16);
    let aws = format!("AKIA{}", "IOSFODNN7EXAMPLE");
    let email = "alice.dev@corp-internal.io";
    let sample = format!("Please inspect {aws} for {email}");

    let masked = cloak_text(&sample, &mut vault);
    assert_eq!(masked.replacements, 2);
    assert!(!masked.cloaked_text.contains(&aws));
    assert!(!masked.cloaked_text.contains(email));

    // Rehydrate 1 char at a time across split boundaries
    let mut rehydrator = StreamingRehydrator::new();
    let mut rebuilt = String::new();
    for ch in masked.cloaked_text.chars() {
        let mut buf = [0u8; 4];
        rebuilt.push_str(&rehydrator.push(ch.encode_utf8(&mut buf), &mut vault));
    }
    rebuilt.push_str(&rehydrator.flush(&mut vault));
    assert_eq!(rebuilt, sample);

    vault.clear();
    assert!(vault.is_empty());
}
