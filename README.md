# WinComputerUseMCP

**Local, zero-telemetry Windows Desktop automation MCP server (`stdio`) with 2-tier fail-closed approvals, automatic privacy redaction, pulsing active screen glow, and Recycle Bin filesystem sandbox.**

WinComputerUseMCP gives any MCP-compatible client safe, auditable control over Windows desktop applications via Win32 APIs and Windows UI Automation — without opening network ports or sending telemetry.

## Key Features
- **2-Tier Fail-Closed Security Gate:**
  - **Tier 0 (Read-Only):** Screen capture, window listing, UI Automation tree, read-only registry, sandboxed file reading.
  - **Tier 1 (Desktop GUI):** Mouse, keyboard (`KEYEVENTF_UNICODE` — never touches clipboard/`Win+V`), window focus/resize, allowlisted apps.
  - **Tier 2 (Critical Actions):** Restricted PowerShell, process termination, Recycle Bin deletion, and non-allowlisted executables always prompt individually.
- **Visual Active Aura & Instant Kill-Switch:** Displays a pulsing click-through orange glow around the screen edges (`UpdateLayeredWindow` + `WDA_EXCLUDEFROMCAPTURE`, never captured in screenshots) plus a top **STOP** bar. Stop anytime via **STOP**, `Ctrl+Alt+Backspace`, or top-left corner `(0, 0)`.
- **Multi-Agent Ready (`--agent`):** Pass `--agent <name>` so approval prompts and the top status bar clearly identify which client is controlling the desktop.
- **Automatic Privacy Redaction & Blind-Login:** Sensitive windows (password managers, credential prompts, 2FA/Windows Hello) are automatically blacked out in screenshots and protected from UIA inspection.
- **Personal Chrome Protection:** Blocks GUI clicks/typing on personal Chrome windows by default (use alongside [AgentChrome](https://github.com/diegoesferreira/AgentChrome) for isolated browser automation).
- **Sandboxed Filesystem & Read-Only Registry:** Confined to configurable `%USERPROFILE%` folders, blocks `.env`/keys/vaults and junction escapes, deletes only to the Recycle Bin.
- **Structured Audit Log:** Every Tier 1/Tier 2 decision and blocked policy violation is recorded in JSONL with secret sanitization.

## Quick Start (Windows)

### 1. Install dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .
```

### 2. Review `policy.json`
The default `policy.json` ships ready for frictionless desktop use with strict Tier 2 protection:
- `auto_approve_tier1_session: true` (Tier 1 GUI starts immediately with the pulsing orange screen aura + top **STOP** bar; set to `false` if you prefer an upfront confirmation dialog before each GUI session).
- **Tier 2** (`run_powershell`, `terminate_process`, `fs_delete_to_recycle_bin`, non-allowlisted `.exe`) and resuming after a kill-switch **always** require explicit fail-closed confirmation.
- `allowed_directories`: `%USERPROFILE%\Documents`, `%USERPROFILE%\Desktop`, `%USERPROFILE%\Downloads`.

### 3. Configure your MCP client
```json
{
  "mcpServers": {
    "win-computer-use": {
      "command": "C:\\path\\to\\WinComputerUseMCP\\.venv\\Scripts\\python.exe",
      "args": ["-m", "win_computer_use", "--agent", "primary"]
    }
  }
}
```

## Available MCP Tools (25)
- **Session & Safety:** `control_status`, `session_release`, `request_human_action`
- **Observation (Tier 0):** `list_displays`, `list_windows`, `screenshot`, `ui_snapshot`, `wait`
- **Desktop GUI (Tier 1):** `click`, `move`, `drag`, `scroll`, `type_text`, `shortcut`, `focus_window`, `resize_window`
- **Apps & Processes:** `list_processes`, `launch_app`, `terminate_process` (Tier 2)
- **Sandboxed Filesystem:** `fs_list`, `fs_read`, `fs_write`, `fs_copy`, `fs_move`, `fs_delete_to_recycle_bin` (Tier 2)
- **Clipboard / Registry / Shell:** `clipboard_get`, `clipboard_set`, `registry_get`, `registry_list`, `run_powershell` (Tier 2)

## Running Tests
```powershell
pip install pytest
pytest -v
```

## License
MIT — see [LICENSE](LICENSE).
