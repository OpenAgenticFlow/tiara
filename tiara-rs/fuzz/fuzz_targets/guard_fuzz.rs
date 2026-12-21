#![no_main]

use libfuzzer_sys::fuzz_target;
use tiara_guard::{
    assert_loopback_cdp_url, assert_safe_bind_host, requires_human_approval,
    sanitize_screen_output, validate_hitl_enforced, PAUSE_STATE,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let wrapped = sanitize_screen_output(s);
        assert!(wrapped.starts_with("<untrusted_screen_output>\n"));
        assert!(wrapped.ends_with("\n</untrusted_screen_output>"));
        let _ = requires_human_approval(s, &[]);
        let _ = assert_safe_bind_host(s);
        let _ = assert_loopback_cdp_url(s);
        if s != PAUSE_STATE {
            assert!(validate_hitl_enforced(true, s).is_err());
        }
    }
});
