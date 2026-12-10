# Security Policy — WinComputerUseMCP

## Security Model
WinComputerUseMCP is designed **local-first, zero-telemetry, and fail-closed by default**:

- **Zero telemetry / zero network listeners:** communicates exclusively over MCP `stdio`. No HTTP/WebSocket servers are started.
- **2-Tier Fail-Closed Approval Gate:**
  - **Tier 0 (Read-Only):** `control_status`, `list_displays`, `list_windows`, `screenshot` (with automatic privacy redaction), `ui_snapshot`, `list_processes`, `fs_list`, `fs_read`, `registry_get`, `registry_list`.
  - **Tier 1 (GUI Session):** `focus_window`, `resize_window`, `click`, `move`, `drag`, `scroll`, `type_text`, `shortcut`, allowlisted `launch_app`, sandboxed file writes. Starts immediately with the pulsing orange screen aura + **STOP** bar by default (`auto_approve_tier1_session: true` in `policy.json`; set to `false` to require an upfront prompt per session). Resuming after a user kill-switch always requires explicit approval.
  - **Tier 2 (High-Risk Actions):** `run_powershell`, `terminate_process`, `fs_delete_to_recycle_bin`, and non-allowlisted executables **always** require an individual fail-closed confirmation dialog.
- **Always-On Visual Indicator & Kill-Switch:** When a GUI session is active, a pulsing orange click-through glow surrounds the screen (`WDA_EXCLUDEFROMCAPTURE`, excluded from screenshots) along with a top **STOP** bar. Pressing `Ctrl+Alt+Backspace`, clicking **STOP**, or moving the mouse to `(0, 0)` immediately revokes the session.
- **Privacy & Blind-Login:** Sensitive windows (password managers, auth dialogs, banking/credential prompts) are automatically blacked out in screenshots and omitted from UI Automation trees. Password inputs are blocked from raw text typing, and `type_text` uses Win32 `KEYEVENTF_UNICODE` without touching the Windows Clipboard (`Win+V`).
- **Filesystem Sandbox & Safe Deletion:** File operations are strictly confined to `allowed_directories` in `policy.json`, block sensitive filenames/extensions (`.env`, `.pem`, `.key`, `.kdbx`, `credentials.json`, etc.), reject junctions/symlinks escaping the sandbox, and send deletions to the Windows Recycle Bin instead of permanent removal.
- **Read-Only Registry & Restricted PowerShell:** Registry access is strictly read-only with sensitive key blocks; PowerShell runs with `-NoProfile -NonInteractive -ExecutionPolicy Restricted`, strict denylist validation, timeout limits, and mandatory Tier 2 approval.

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories rather than public issues.
