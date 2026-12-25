//! Pure-Rust OS-kernel Safe YOLO Sandbox (`yolo`) & `zeroize`-backed RAM-only LLM Cloak (`cloak`).

pub mod cloak;
pub mod yolo;

pub use cloak::{
    cloak_text, CloakResult, CloakVault, StreamingRehydrator, CLOAK_UPSTREAMS,
};
pub use yolo::{
    build_linux_bubblewrap_args, build_macos_seatbelt_profile, build_yolo_invocation,
    detect_sandbox_backend, run_yolo_self_test, NetworkMode, SandboxBackend, YoloInvocation,
    YoloOptions, YoloSelfTestResult,
};
