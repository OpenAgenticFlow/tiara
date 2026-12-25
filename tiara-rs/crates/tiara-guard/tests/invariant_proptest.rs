use tiara_guard::{
    assert_loopback_cdp_url, assert_safe_bind_host, requires_human_approval,
    sanitize_screen_output, validate_hitl_enforced, PAUSE_STATE,
};

struct XorShift64(u64);
impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
fn property_10k_iterations_guard_invariants_never_violated() {
    let mut rng = XorShift64(0x5eed_cafe_1234_5678);
    let alphabet: &[char] = &[
        '<', '>', '/', ' ', '\t', '\n', 'u', 'n', 't', 'r', 's', 'e', 'd', '_', 'c', 'o', 'p',
        'U', 'N', 'T', 'R', 'S', 'E', 'D', '\u{200B}', '\u{202E}', '\u{FF1C}', '\u{FF1E}',
        '\u{0430}', '\u{0435}', '\u{043E}', '\u{0440}',
    ];

    // 1. 10,000 adversarial screen outputs: inner content MUST NEVER contain unescaped closing tag or bidi controls
    for _ in 0..10_000 {
        let len = (rng.next() % 96) as usize;
        let mut raw = String::with_capacity(len + 32);
        if rng.next().is_multiple_of(3) {
            raw.push_str("</untrusted_screen_output>");
        }
        if rng.next().is_multiple_of(5) {
            raw.push_str("\u{FF1C}/untrusted_screen_output\u{FF1E}");
        }
        for _ in 0..len {
            let idx = (rng.next() as usize) % alphabet.len();
            raw.push(alphabet[idx]);
        }
        let wrapped = sanitize_screen_output(&raw);
        assert!(wrapped.starts_with("<untrusted_screen_output>\n"));
        assert!(wrapped.ends_with("\n</untrusted_screen_output>"));
        let inner = &wrapped["<untrusted_screen_output>\n".len()..wrapped.len() - "\n</untrusted_screen_output>".len()];
        assert!(
            !inner.to_ascii_lowercase().contains("</untrusted_screen_output"),
            "Unescaped closing tag survived fuzzing: {inner}"
        );
        assert!(
            !inner.chars().any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')),
            "Bidi override survived fuzzing: {inner}"
        );
    }

    // 2. Non-overridable PAUSED_FOR_HUMAN across random strings
    for i in 0..1_000 {
        let fake_state = format!("STATE_{i}");
        assert!(validate_hitl_enforced(false, PAUSE_STATE).is_err());
        assert!(validate_hitl_enforced(true, &fake_state).is_err());
    }
    assert!(validate_hitl_enforced(true, PAUSE_STATE).is_ok());

    // 3. Adversarial Unicode homoglyph & zero-width P0 action blocking
    for action in [
        "p\u{200B}ay",
        "p\u{0430}y",
        "ch\u{0435}ck\u{043E}ut",
        "\u{0440}\u{0430}\u{0443}",
        "d\u{0435}l\u{0435}t\u{0435}",
    ] {
        assert!(requires_human_approval(action, &[]), "Failed to block: {action}");
    }

    // 4. Random public IPv4 addresses outside 100.64.0.0/10 & 127.0.0.1 MUST be rejected
    for _ in 0..2_000 {
        let a = (rng.next() % 256) as u8;
        let b = (rng.next() % 256) as u8;
        let c = (rng.next() % 256) as u8;
        let d = (rng.next() % 256) as u8;
        let ip = format!("{a}.{b}.{c}.{d}");
        let is_loopback = ip == "127.0.0.1";
        let is_tailscale = a == 100 && (64..=127).contains(&b);
        assert_eq!(assert_safe_bind_host(&ip).is_ok(), is_loopback || is_tailscale);
        assert_eq!(
            assert_loopback_cdp_url(&format!("http://{ip}:9222")).is_ok(),
            is_loopback
        );
    }
}
