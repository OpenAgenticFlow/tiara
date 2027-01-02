//! Pure-Rust MCP Action Proxy & TOFU Rug-Pull Lockfile (`RP-001` / `RP-002`).

pub mod lockfile;
pub mod proxy;

pub use lockfile::{
    compute_tool_schema_digest, list_mcp_locks, reset_mcp_lock, resolve_mcp_lock_path,
    verify_or_pin_mcp_tools, LockVerifyResult, McpLockSummary, RESERVED_HOST_TOOL_NAMES,
};
pub use proxy::{
    process_client_frame, process_upstream_frame, read_bounded_line, run_stdio_mcp_proxy,
    ProxyFrameAction, MAX_MCP_FRAME_BYTES, MAX_PENDING_TOOLS_LIST_IDS,
};
