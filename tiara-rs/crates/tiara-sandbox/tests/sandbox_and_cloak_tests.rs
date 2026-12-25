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
fn zeroize_cloak_vault_masks_card_without_phone_fragmentation_and_rehydrates_all_splits() {
    let mut vault = CloakVault::new(Duration::from_secs(60), 32);
    let aws = format!("AKIA{}", "IOSFODNN7EXAMPLE");
    let oai = format!("sk-proj-{}", "AbCdEfGhIjKlMnOpQrStUvWx");
    let card = "4111-1111-1111-1111";
    let rrn = "900101-1234567";
    let ssn = "123-45-6789";
    let email = "alice.dev@corp-internal.io";
    let sample = format!(
        "한국어 요약 🛡 AWS={aws}, OAI={oai}, CARD={card}, RRN={rrn}, SSN={ssn}, EMAIL={email} 끝!"
    );

    let masked = cloak_text(&sample, &mut vault);
    assert_eq!(masked.replacements, 6, "cloaked={}", masked.cloaked_text);
    for raw in [&aws, &oai, &card.to_string(), &rrn.to_string(), &ssn.to_string(), &email.to_string()] {
        assert!(!masked.cloaked_text.contains(raw.as_str()), "raw leaked: {raw}");
    }
    // Critical: 16-digit card must NOT be fragmented as {{TIARA_PHONE_1}}-1111
    assert!(!masked.cloaked_text.contains("-1111"), "card trailing digits leaked!");
    assert!(masked.cloaked_text.contains("{{TIARA_CARD_"));

    // Exhaustive split-chunk streaming rehydration at 1, 2, 3, 5, 7 char boundaries (incl. multi-byte UTF-8)
    let chars: Vec<char> = masked.cloaked_text.chars().collect();
    for step in [1usize, 2, 3, 5, 7] {
        let mut reh = StreamingRehydrator::new();
        let mut restored = String::new();
        for chunk in chars.chunks(step) {
            let s: String = chunk.iter().collect();
            restored.push_str(&reh.push(&s, &mut vault));
        }
        restored.push_str(&reh.flush(&mut vault));
        assert_eq!(restored, sample, "mismatch at chunk step={step}");
    }

    // Lookup returns Zeroizing<String>
    let ph = vault.get_or_mint("SECRET", &aws);
    assert_eq!(vault.lookup(&ph).as_deref().map(|z| z.as_str()), Some(aws.as_str()));

    vault.clear();
    assert_eq!(vault.len(), 0);
}

#[test]
fn cloak_vault_btree_fifo_eviction_respects_max_entries() {
    let mut vault = CloakVault::new(Duration::from_secs(60), 4);
    let mut phs = Vec::new();
    for i in 0..10 {
        let ph = vault.get_or_mint("SECRET", &format!("secret-value-{i}"));
        phs.push(ph);
    }
    assert_eq!(vault.len(), 4);
    // Oldest 6 (0..6) must be evicted; newest 4 (6..10) must survive
    for ph in &phs[..6] {
        assert!(vault.lookup(ph).is_none(), "expected {ph} to be evicted");
    }
    for (idx, ph) in phs[6..].iter().enumerate() {
        assert_eq!(
            vault.lookup(ph).as_deref().map(|z| z.as_str()),
            Some(format!("secret-value-{}", idx + 6).as_str())
        );
    }
}
