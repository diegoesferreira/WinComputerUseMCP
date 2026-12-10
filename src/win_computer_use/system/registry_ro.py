"""Leitura estritamente SOMENTE-LEITURA do Registro do Windows via winreg nativo.

Este módulo deliberadamente não possui nenhuma função de escrita, criação ou exclusão.
"""

from __future__ import annotations

import re
import winreg
from typing import Any

from win_computer_use.security.policy import PolicyConfig

_SECRET_VALUE_NAME_RE = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|passwd|pwd|credential|auth|bearer|private[_-]?key)"
)

_HIVE_MAP: dict[str, int] = {
    "HKCU": winreg.HKEY_CURRENT_USER,
    "HKEY_CURRENT_USER": winreg.HKEY_CURRENT_USER,
    "HKLM": winreg.HKEY_LOCAL_MACHINE,
    "HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE,
    "HKCR": winreg.HKEY_CLASSES_ROOT,
    "HKEY_CLASSES_ROOT": winreg.HKEY_CLASSES_ROOT,
    "HKCC": winreg.HKEY_CURRENT_CONFIG,
    "HKEY_CURRENT_CONFIG": winreg.HKEY_CURRENT_CONFIG,
}

_REG_TYPE_NAMES: dict[int, str] = {
    winreg.REG_SZ: "REG_SZ",
    winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ",
    winreg.REG_BINARY: "REG_BINARY",
    winreg.REG_DWORD: "REG_DWORD",
    winreg.REG_MULTI_SZ: "REG_MULTI_SZ",
    winreg.REG_QWORD: "REG_QWORD",
    winreg.REG_NONE: "REG_NONE",
}


def _format_reg_value(value: Any, reg_type: int, *, value_name: str = "") -> Any:
    if value_name and _SECRET_VALUE_NAME_RE.search(value_name):
        return "<REDACTED_SECRET>"
    if reg_type == winreg.REG_BINARY and isinstance(value, (bytes, bytearray)):
        preview = value[:128]
        hex_str = " ".join(f"{b:02x}" for b in preview)
        if len(value) > 128:
            hex_str += f" ... ({len(value)} bytes)"
        return hex_str
    if reg_type == winreg.REG_DWORD and isinstance(value, int):
        return value & 0xFFFFFFFF
    if reg_type == winreg.REG_QWORD and isinstance(value, int):
        return value & 0xFFFFFFFFFFFFFFFF
    return value


def registry_get(
    policy: PolicyConfig,
    hive: str,
    subkey: str,
    value_name: str = "",
) -> dict[str, Any]:
    """Lê um único valor de uma chave do Registro usando KEY_READ (somente leitura)."""
    hive_norm, subkey_clean = policy.validate_registry_access(hive, subkey)
    root = _HIVE_MAP[hive_norm]
    lookup_name = "" if value_name == "(default)" else value_name

    with winreg.OpenKey(root, subkey_clean, 0, winreg.KEY_READ) as key:
        val, rtype = winreg.QueryValueEx(key, lookup_name)

    return {
        "hive": hive_norm,
        "subkey": subkey_clean,
        "name": value_name or "(default)",
        "type": _REG_TYPE_NAMES.get(rtype, f"TYPE({rtype})"),
        "value": _format_reg_value(val, rtype, value_name=lookup_name),
    }


def registry_list(
    policy: PolicyConfig,
    hive: str,
    subkey: str,
    *,
    max_items: int = 100,
) -> dict[str, Any]:
    """Lista subchaves e valores de uma chave do Registro usando KEY_READ (somente leitura)."""
    hive_norm, subkey_clean = policy.validate_registry_access(hive, subkey)
    root = _HIVE_MAP[hive_norm]
    limit = max(1, min(300, int(max_items)))

    subkeys: list[str] = []
    values: list[dict[str, Any]] = []

    with winreg.OpenKey(root, subkey_clean, 0, winreg.KEY_READ) as key:
        num_subkeys, num_values, _ = winreg.QueryInfoKey(key)
        for i in range(min(num_subkeys, limit)):
            try:
                subkeys.append(winreg.EnumKey(key, i))
            except OSError:
                break
        for i in range(min(num_values, limit)):
            try:
                name, val, rtype = winreg.EnumValue(key, i)
                values.append(
                    {
                        "name": name or "(default)",
                        "type": _REG_TYPE_NAMES.get(rtype, f"TYPE({rtype})"),
                        "value": _format_reg_value(val, rtype, value_name=name),
                    }
                )
            except OSError:
                break

    return {
        "hive": hive_norm,
        "subkey": subkey_clean,
        "total_subkeys": num_subkeys,
        "total_values": num_values,
        "subkeys": subkeys,
        "values": values,
    }
