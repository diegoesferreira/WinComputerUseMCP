"""Carregamento e validação determinística das políticas de segurança (policy.json)."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp.server.mcpserver.exceptions import ToolError

from win_computer_use import DEFAULT_POLICY_PATH

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)

_MODIFIER_ALIASES = {
    "control": "ctrl",
    "lctrl": "ctrl",
    "rctrl": "ctrl",
    "ctrl": "ctrl",
    "alt": "alt",
    "lalt": "alt",
    "ralt": "alt",
    "menu": "alt",
    "shift": "shift",
    "lshift": "shift",
    "rshift": "shift",
    "win": "win",
    "lwin": "win",
    "rwin": "win",
    "windows": "win",
    "super": "win",
    "meta": "win",
}

_KEY_ALIASES = {
    "delete": "del",
    "escape": "esc",
    "return": "enter",
    "back": "backspace",
    "bs": "backspace",
    "spacebar": "space",
    "pgup": "pageup",
    "pgdn": "pagedown",
}

_MODIFIER_ORDER = ("ctrl", "alt", "shift", "win")


class PolicyViolationError(ToolError, PermissionError):
    """Lançada quando uma operação viola uma regra rígida da política de segurança."""


@dataclass
class PolicyConfig:
    """Políticas carregadas de policy.json."""

    # Aprovação e parada de emergência
    consent_timeout_seconds: int = 30
    fail_closed: bool = True
    auto_approve_tier1_session: bool = False
    enable_status_bar: bool = True
    enable_corner_failsafe: bool = True
    kill_hotkey: str = "ctrl+alt+backspace"

    # Filesystem sandbox
    allowed_directories: list[Path] = field(default_factory=list)
    blocked_path_segments: set[str] = field(default_factory=set)
    blocked_extensions: set[str] = field(default_factory=set)
    blocked_filenames: set[str] = field(default_factory=set)
    max_read_bytes: int = 524_288
    max_list_items: int = 300

    # Privacidade e Blind-Login
    redact_sensitive_windows: bool = True
    sensitive_window_titles: list[str] = field(default_factory=list)
    sensitive_processes: set[str] = field(default_factory=set)
    human_auth_window_titles: list[str] = field(default_factory=list)
    human_auth_processes: set[str] = field(default_factory=set)
    authorized_autofill_titles: list[str] = field(default_factory=list)

    # Proteção do Chrome pessoal
    block_personal_chrome_gui: bool = True
    chrome_processes: set[str] = field(default_factory=lambda: {"chrome.exe"})
    allowed_window_title_markers: list[str] = field(default_factory=lambda: ["agentchrome", "agent workspace"])

    # Processos e apps
    protected_processes: set[str] = field(default_factory=set)
    allowed_apps: dict[str, str] = field(default_factory=dict)

    # Entrada física
    blocked_shortcuts: set[str] = field(default_factory=set)
    max_wait_seconds: int = 30
    max_type_length: int = 4000
    type_char_delay_seconds: float = 0.012

    # Registro (somente leitura)
    registry_read_only: bool = True
    allowed_hives: set[str] = field(default_factory=set)
    blocked_subkey_prefixes: list[str] = field(default_factory=list)

    # PowerShell restrito
    ps_max_timeout_seconds: int = 60
    ps_max_output_chars: int = 16_000
    ps_blocked_patterns: list[re.Pattern[str]] = field(default_factory=list)

    # Captura de tela
    screenshot_max_dimension: int = 1440

    # Origem
    source_path: Path | None = None

    # ------------------------------------------------------------------
    # Validadores de Filesystem
    # ------------------------------------------------------------------

    def validate_filesystem_path(
        self,
        raw_path: str,
        *,
        allow_directory: bool = True,
    ) -> Path:
        """Valida estritamente um caminho contra a sandbox e lista de bloqueios.

        Bloqueia:
        - caminhos vazios, bytes nulos, UNC (\\\\server\\share), device paths (\\\\.\\)
        - Alternate Data Streams (':' fora da letra do drive)
        - nomes reservados do Windows (CON, NUL, COM1, etc.)
        - fuga por '..' ou por symlinks/junctions usando os.path.realpath()
        - qualquer segmento, arquivo ou extensão sensível
        """
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise PolicyViolationError("Caminho de arquivo vazio ou inválido.")
        cleaned = raw_path.strip()
        if "\x00" in cleaned:
            raise PolicyViolationError("Caminho contém byte nulo proibido.")
        if cleaned.startswith("\\\\") or cleaned.startswith("//"):
            raise PolicyViolationError(
                "Caminhos de rede UNC ou de dispositivo Windows (\\\\...) são bloqueados."
            )

        expanded = os.path.expanduser(cleaned)
        # Rejeita Alternate Data Streams (':' fora do índice 1 da letra de drive)
        drive, tail = os.path.splitdrive(expanded)
        if ":" in tail:
            raise PolicyViolationError("Alternate Data Streams (:) não são permitidos.")
        if not drive:
            raise PolicyViolationError(
                f"Informe um caminho absoluto com letra de unidade (ex.: C:\\...); recebido: {raw_path!r}"
            )

        candidate = Path(os.path.abspath(expanded))

        # Resolve symlinks/junctions até o ancestral mais profundo existente
        resolved = self._resolve_realpath_safely(candidate)

        # Verifica contenção estrita dentro das pastas liberadas
        if not self.allowed_directories:
            raise PolicyViolationError("Nenhuma pasta liberada configurada em policy.json.")

        allowed_real_dirs = [Path(os.path.realpath(str(d))) for d in self.allowed_directories]
        in_allowed = False
        matched_root: Path | None = None
        for root in allowed_real_dirs:
            try:
                common = Path(os.path.commonpath([str(root), str(resolved)]))
            except ValueError:
                continue
            if os.path.normcase(str(common)) == os.path.normcase(str(root)):
                in_allowed = True
                matched_root = root
                break

        if not in_allowed or matched_root is None:
            allowed_list = ", ".join(str(d) for d in self.allowed_directories)
            raise PolicyViolationError(
                f"Acesso negado fora das pastas liberadas ({allowed_list}): {resolved}"
            )

        # Checa tanto o caminho informado quanto o realpath resolvido contra bloqueios
        for path_to_check in (candidate, resolved):
            self._check_blocked_components(path_to_check, matched_root)

        if not allow_directory and resolved.exists() and resolved.is_dir():
            raise PolicyViolationError(f"O caminho aponta para uma pasta, não um arquivo: {resolved}")

        return resolved

    @staticmethod
    def _resolve_realpath_safely(candidate: Path) -> Path:
        """Resolve symlinks/junctions mesmo quando o arquivo final ainda não existe."""
        if candidate.exists() or candidate.is_symlink():
            return Path(os.path.realpath(str(candidate)))

        missing_parts: list[str] = []
        current = candidate
        while not current.exists() and not current.is_symlink():
            parent = current.parent
            if parent == current:
                break
            missing_parts.append(current.name)
            current = parent
        base = Path(os.path.realpath(str(current)))
        for part in reversed(missing_parts):
            base = base / part
        return base

    def _check_blocked_components(self, path: Path, allowed_root: Path) -> None:
        # Verifica nomes reservados e segmentos bloqueados abaixo da raiz liberada
        try:
            rel = path.relative_to(allowed_root)
            parts_to_inspect = list(rel.parts)
        except ValueError:
            parts_to_inspect = list(path.parts)

        # Também checa segmentos absolutos críticos (ex.: C:\Windows, AppData, .ssh)
        all_parts = [p.lower().rstrip("\\/") for p in path.parts if p and not p.endswith(":\\")]
        for part in all_parts:
            if part in self.blocked_path_segments:
                raise PolicyViolationError(
                    f"Caminho bloqueado pela política de segurança (segmento '{part}'): {path}"
                )

        for part in parts_to_inspect:
            low = part.lower().strip()
            stem = low.split(".")[0]
            if stem in _WINDOWS_RESERVED_NAMES:
                raise PolicyViolationError(f"Nome reservado do Windows bloqueado: {part!r}")

        name_lower = path.name.lower()
        if name_lower in self.blocked_filenames:
            raise PolicyViolationError(f"Arquivo sensível bloqueado pela política: {path.name}")

        # Verifica todas as extensões (ex.: .env, .env.local, foo.key.bak)
        suffixes = [s.lower() for s in path.suffixes]
        for suffix in suffixes:
            if suffix in self.blocked_extensions:
                raise PolicyViolationError(
                    f"Extensão sensível bloqueada pela política ('{suffix}'): {path.name}"
                )
        if name_lower.startswith(".env.") or name_lower == ".env":
            raise PolicyViolationError(f"Arquivo de variáveis de ambiente bloqueado: {path.name}")

    # ------------------------------------------------------------------
    # Validadores de Janelas, Privacidade e Blind-Login
    # ------------------------------------------------------------------

    def is_human_auth_window(self, title: str, process_name: str = "") -> bool:
        """Detecta Windows Hello, UAC, 2FA, OTP ou Passkey que exigem ação humana."""
        proc = (process_name or "").strip().lower()
        if proc and proc in self.human_auth_processes:
            return True
        low_title = (title or "").strip().lower()
        return any(token in low_title for token in self.human_auth_window_titles)

    def is_authorized_autofill_window(self, title: str) -> bool:
        """Indica se a janela corresponde a um site/app explicitamente autorizado para autofill."""
        low_title = (title or "").strip().lower()
        if not low_title:
            return False
        return any(marker in low_title for marker in self.authorized_autofill_titles)

    def is_sensitive_window(self, title: str, process_name: str = "") -> bool:
        """Indica se a janela deve receber tarja preta em screenshots e ser oculta na UIA."""
        if not self.redact_sensitive_windows:
            return False
        proc = (process_name or "").strip().lower()
        # Processos de cofre de senhas e autenticação do SO NUNCA são liberados
        if proc and proc in self.sensitive_processes:
            return True
        low_title = (title or "").strip().lower()
        if not low_title:
            return False
        # Se for uma tela de login explicitamente autorizada pelo usuário para autofill
        # (e não um processo de cofre/UAC), permite visualização sem expor campos de senha
        if self.is_authorized_autofill_window(title) and not self.is_human_auth_window(title, proc):
            return False
        return any(token in low_title for token in self.sensitive_window_titles)

    def is_personal_chrome_blocked(self, title: str, process_name: str = "") -> bool:
        """Bloqueia interação GUI acidental na janela pessoal do Chrome."""
        if not self.block_personal_chrome_gui:
            return False
        proc = (process_name or "").strip().lower()
        if proc not in self.chrome_processes:
            return False
        low_title = (title or "").strip().lower()
        if any(marker in low_title for marker in self.allowed_window_title_markers):
            return False
        if self.is_authorized_autofill_window(title):
            return False
        return True

    # ------------------------------------------------------------------
    # Validadores de Processos, Atalhos, Registro e PowerShell
    # ------------------------------------------------------------------

    def is_protected_process(self, process_name: str, pid: int | None = None) -> bool:
        """Impede encerramento ou Alt+F4 sobre processos críticos e o próprio servidor."""
        if pid is not None and (pid <= 4 or pid in (os.getpid(), os.getppid())):
            return True
        proc = (process_name or "").strip().lower()
        if not proc:
            return False
        return proc in self.protected_processes or f"{proc}.exe" in self.protected_processes

    def normalize_shortcut(self, shortcut: str) -> str:
        """Normaliza um atalho para forma canônica 'mod1+mod2+tecla'."""
        if not isinstance(shortcut, str) or not shortcut.strip():
            raise PolicyViolationError("Atalho vazio ou inválido.")
        raw_parts = [p.strip().lower() for p in shortcut.split("+") if p.strip()]
        if not raw_parts:
            raise PolicyViolationError("Atalho vazio ou inválido.")

        modifiers: set[str] = set()
        keys: list[str] = []
        for part in raw_parts:
            if part in _MODIFIER_ALIASES:
                modifiers.add(_MODIFIER_ALIASES[part])
            else:
                keys.append(_KEY_ALIASES.get(part, part))

        ordered_mods = [m for m in _MODIFIER_ORDER if m in modifiers]
        return "+".join([*ordered_mods, *keys])

    def validate_shortcut(self, shortcut: str, foreground_process: str = "") -> str:
        """Valida atalho contra lista de bloqueio e proteção de processos críticos."""
        canonical = self.normalize_shortcut(shortcut)
        if canonical in self.blocked_shortcuts:
            raise PolicyViolationError(
                f"Atalho bloqueado pela política de segurança: {canonical!r}"
            )
        if canonical == "alt+f4" and self.is_protected_process(foreground_process):
            raise PolicyViolationError(
                f"Alt+F4 bloqueado porque a janela ativa pertence a processo protegido ({foreground_process})."
            )
        return canonical

    def validate_registry_access(self, hive: str, subkey: str) -> tuple[str, str]:
        """Valida leitura somente-leitura no Registro do Windows."""
        if not isinstance(hive, str) or not hive.strip():
            raise PolicyViolationError("Hive de registro inválido.")
        hive_norm = hive.strip().upper().rstrip(":")
        if hive_norm not in self.allowed_hives:
            raise PolicyViolationError(
                f"Hive '{hive_norm}' não permitido. Permitidos: {', '.join(sorted(self.allowed_hives))}"
            )
        subkey_clean = (subkey or "").strip().replace("/", "\\").strip("\\")
        subkey_low = subkey_clean.lower()
        for prefix in self.blocked_subkey_prefixes:
            if subkey_low == prefix or subkey_low.startswith(prefix + "\\"):
                raise PolicyViolationError(
                    f"Chave sensível do Registro bloqueada pela política: {hive_norm}\\{subkey_clean}"
                )
        return hive_norm, subkey_clean

    def validate_powershell_command(self, command: str) -> str:
        """Valida comando PowerShell contra padrões destrutivos, rede e ofuscação."""
        if not isinstance(command, str) or not command.strip():
            raise PolicyViolationError("Comando PowerShell vazio.")
        cleaned = command.strip()
        if len(cleaned) > 2000:
            raise PolicyViolationError("Comando PowerShell excede o limite de 2000 caracteres.")
        if "\x00" in cleaned:
            raise PolicyViolationError("Comando PowerShell contém byte nulo.")

        # Verifica tanto a string original quanto a versão sem crases (`) e sem concatenação trivial
        deobfuscated = cleaned.replace("`", "")
        compact = re.sub(r'["\']\s*\+\s*["\']', "", deobfuscated)

        for candidate in (cleaned, deobfuscated, compact):
            for pattern in self.ps_blocked_patterns:
                if pattern.search(candidate):
                    raise PolicyViolationError(
                        f"Comando PowerShell bloqueado pela política de segurança (regra: {pattern.pattern})."
                    )
        return cleaned


def _lower_list(items: Any) -> list[str]:
    if not isinstance(items, list):
        return []
    return [str(x).strip().lower() for x in items if str(x).strip()]


def load_policy(path: Path | str | None = None) -> PolicyConfig:
    """Carrega policy.json a partir do caminho informado, variável de ambiente ou padrão."""
    env_override = os.environ.get("WIN_COMPUTER_USE_POLICY")
    chosen = Path(path) if path is not None else (Path(env_override) if env_override else DEFAULT_POLICY_PATH)

    if not chosen.is_file():
        raise FileNotFoundError(f"Arquivo de política de segurança não encontrado: {chosen}")

    raw = json.loads(chosen.read_text(encoding="utf-8-sig"))
    approval = raw.get("approval", {})
    fs = raw.get("filesystem", {})
    privacy = raw.get("privacy", {})
    chrome = raw.get("chrome_protection", {})
    procs = raw.get("processes", {})
    inp = raw.get("input", {})
    reg = raw.get("registry", {})
    ps = raw.get("powershell", {})
    shot = raw.get("screenshot", {})

    cfg = PolicyConfig(
        consent_timeout_seconds=max(5, min(120, int(approval.get("consent_timeout_seconds", 30)))),
        fail_closed=True,  # Sempre forçado fail-closed por design
        auto_approve_tier1_session=bool(approval.get("auto_approve_tier1_session", False)),
        enable_status_bar=bool(approval.get("enable_status_bar", True)),
        enable_corner_failsafe=bool(approval.get("enable_corner_failsafe", True)),
        kill_hotkey=str(approval.get("kill_hotkey", "ctrl+alt+backspace")).strip().lower(),
        allowed_directories=[
            Path(os.path.expandvars(os.path.expanduser(str(d)))).resolve()
            for d in fs.get("allowed_directories", [])
        ],
        blocked_path_segments=set(_lower_list(fs.get("blocked_path_segments", []))),
        blocked_extensions={
            e if e.startswith(".") else f".{e}"
            for e in _lower_list(fs.get("blocked_extensions", []))
        },
        blocked_filenames=set(_lower_list(fs.get("blocked_filenames", []))),
        max_read_bytes=max(1024, int(fs.get("max_read_bytes", 524_288))),
        max_list_items=max(10, int(fs.get("max_list_items", 300))),
        redact_sensitive_windows=bool(privacy.get("redact_sensitive_windows", True)),
        sensitive_window_titles=_lower_list(privacy.get("sensitive_window_titles", [])),
        sensitive_processes=set(_lower_list(privacy.get("sensitive_processes", []))),
        human_auth_window_titles=_lower_list(privacy.get("human_auth_window_titles", [])),
        human_auth_processes=set(_lower_list(privacy.get("human_auth_processes", []))),
        authorized_autofill_titles=_lower_list(privacy.get("authorized_autofill_titles", [])),
        block_personal_chrome_gui=bool(chrome.get("block_personal_chrome_gui", True)),
        chrome_processes=set(_lower_list(chrome.get("chrome_processes", ["chrome.exe"]))),
        allowed_window_title_markers=_lower_list(
            chrome.get("allowed_window_title_markers", ["agentchrome", "agent workspace"])
        ),
        protected_processes=set(_lower_list(procs.get("protected_processes", []))),
        allowed_apps={
            str(k).strip().lower(): os.path.expandvars(os.path.expanduser(str(v)))
            for k, v in (procs.get("allowed_apps", {}) or {}).items()
        },
        blocked_shortcuts=set(),
        max_wait_seconds=max(1, min(60, int(inp.get("max_wait_seconds", 30)))),
        max_type_length=max(1, min(10_000, int(inp.get("max_type_length", 4000)))),
        type_char_delay_seconds=max(0.0, min(0.2, float(inp.get("type_char_delay_seconds", 0.012)))),
        registry_read_only=True,  # Sempre somente-leitura por design
        allowed_hives={str(h).strip().upper() for h in reg.get("allowed_hives", [])},
        blocked_subkey_prefixes=_lower_list(reg.get("blocked_subkey_prefixes", [])),
        ps_max_timeout_seconds=max(1, min(60, int(ps.get("max_timeout_seconds", 60)))),
        ps_max_output_chars=max(1000, min(64_000, int(ps.get("max_output_chars", 16_000)))),
        ps_blocked_patterns=[re.compile(str(p)) for p in ps.get("blocked_patterns", [])],
        screenshot_max_dimension=max(640, min(2560, int(shot.get("max_dimension", 1440)))),
        source_path=chosen,
    )

    # Normaliza todos os atalhos bloqueados
    cfg.blocked_shortcuts = {
        cfg.normalize_shortcut(str(s)) for s in inp.get("blocked_shortcuts", [])
    }
    return cfg
