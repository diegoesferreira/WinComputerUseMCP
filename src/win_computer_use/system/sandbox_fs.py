"""Operações de arquivos estritamente confinadas às pastas liberadas + Lixeira nativa Win32."""

from __future__ import annotations

import codecs
import ctypes
import ctypes.wintypes as wt
import fnmatch
import os
import shutil
from pathlib import Path
from typing import Any

from win_computer_use.security.policy import PolicyConfig, PolicyViolationError

shell32 = ctypes.windll.shell32

FO_DELETE = 3
FOF_SILENT = 0x0004
FOF_NOCONFIRMATION = 0x0010
FOF_ALLOWUNDO = 0x0040
FOF_NOERRORUI = 0x0400


class SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [
        ("hwnd", wt.HWND),
        ("wFunc", wt.UINT),
        ("pFrom", wt.LPCWSTR),
        ("pTo", wt.LPCWSTR),
        ("fFlags", wt.WORD),
        ("fAnyOperationsAborted", wt.BOOL),
        ("hNameMappings", ctypes.c_void_p),
        ("lpszProgressTitle", wt.LPCWSTR),
    ]


shell32.SHFileOperationW.argtypes = [ctypes.POINTER(SHFILEOPSTRUCTW)]
shell32.SHFileOperationW.restype = ctypes.c_int

_BOM_ENCODINGS = (
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def _detect_encoding(path: Path, default: str = "utf-8") -> str:
    if codecs.lookup(default).name != "utf-8":
        return default
    with open(path, "rb") as fh:
        head = fh.read(3)
    for bom, enc in _BOM_ENCODINGS:
        if head.startswith(bom):
            return enc
    return default


def _is_link(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


def fs_list(
    policy: PolicyConfig,
    path: str,
    *,
    pattern: str | None = None,
    recursive: bool = False,
) -> dict[str, Any]:
    """Lista arquivos/pastas dentro das pastas liberadas, omitindo itens bloqueados."""
    root = policy.validate_filesystem_path(path, allow_directory=True)
    if not root.exists():
        raise FileNotFoundError(f"Diretório não encontrado: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"O caminho não é um diretório: {root}")

    items: list[dict[str, Any]] = []
    truncated = False
    pending = [root]

    while pending:
        current = pending.pop()
        try:
            with os.scandir(current) as scan:
                entries = sorted(scan, key=lambda e: (not e.is_dir(follow_symlinks=False), e.name.lower()))
        except OSError:
            continue

        for entry in entries:
            entry_path = Path(entry.path)
            # Valida cada entrada contra política (evita vazar .env, .key, links para fora)
            try:
                policy.validate_filesystem_path(str(entry_path), allow_directory=True)
            except PolicyViolationError:
                continue

            is_dir = entry.is_dir(follow_symlinks=False)
            is_lnk = _is_link(entry_path)

            if pattern is None or fnmatch.fnmatch(entry.name.lower(), pattern.lower()):
                try:
                    size = entry.stat(follow_symlinks=False).st_size if not is_dir else 0
                except OSError:
                    size = 0
                items.append(
                    {
                        "name": entry.name,
                        "relative_path": str(entry_path.relative_to(root)),
                        "type": "link" if is_lnk else ("dir" if is_dir else "file"),
                        "size_bytes": size,
                    }
                )
                if len(items) >= policy.max_list_items:
                    truncated = True
                    return {
                        "directory": str(root),
                        "count": len(items),
                        "truncated": True,
                        "items": items,
                    }

            if recursive and is_dir and not is_lnk:
                pending.append(entry_path)

    return {
        "directory": str(root),
        "count": len(items),
        "truncated": truncated,
        "items": items,
    }


def fs_read(
    policy: PolicyConfig,
    path: str,
    *,
    offset_line: int | None = None,
    limit_lines: int | None = None,
    encoding: str = "utf-8",
) -> dict[str, Any]:
    """Lê texto de um arquivo dentro das pastas liberadas respeitando limite de tamanho."""
    target = policy.validate_filesystem_path(path, allow_directory=False)
    if not target.exists():
        raise FileNotFoundError(f"Arquivo não encontrado: {target}")
    if not target.is_file():
        raise IsADirectoryError(f"O caminho não é um arquivo: {target}")

    size = target.stat().st_size
    if offset_line is None and limit_lines is None and size > policy.max_read_bytes:
        raise ValueError(
            f"Arquivo excede limite de {policy.max_read_bytes:,} bytes ({size:,} bytes). "
            "Use offset_line e limit_lines para ler por partes."
        )
    if offset_line is not None and offset_line < 1:
        raise ValueError("offset_line deve ser >= 1.")
    if limit_lines is not None and limit_lines < 1:
        raise ValueError("limit_lines deve ser >= 1.")

    enc = _detect_encoding(target, encoding)
    with open(target, "r", encoding=enc, errors="replace") as fh:
        if offset_line is None and limit_lines is None:
            content = fh.read()
            return {"path": str(target), "size_bytes": size, "content": content}

        start = (offset_line or 1) - 1
        end = start + limit_lines if limit_lines is not None else float("inf")
        selected: list[str] = []
        chars = 0
        line_no = 0
        for line in fh:
            line_no += 1
            if start < line_no <= end:
                chars += len(line)
                if chars > policy.max_read_bytes:
                    raise ValueError(
                        f"Trecho solicitado excede {policy.max_read_bytes:,} caracteres. Reduza limit_lines."
                    )
                selected.append(line)
        return {
            "path": str(target),
            "total_lines": line_no,
            "start_line": start + 1,
            "end_line": min(int(end) if end != float("inf") else line_no, line_no),
            "content": "".join(selected),
        }


def fs_write(
    policy: PolicyConfig,
    path: str,
    content: str,
    *,
    append: bool = False,
    create_parents: bool = True,
) -> dict[str, Any]:
    """Cria, sobrescreve ou acrescenta texto em arquivo dentro das pastas liberadas."""
    target = policy.validate_filesystem_path(path, allow_directory=False)
    if create_parents:
        target.parent.mkdir(parents=True, exist_ok=True)
        # Revalida após criar pais (proteção contra corrida de symlink)
        target = policy.validate_filesystem_path(str(target), allow_directory=False)

    mode = "a" if append else "w"
    with open(target, mode, encoding="utf-8", newline="\n") as fh:
        fh.write(content.replace("\r\n", "\n"))

    return {
        "path": str(target),
        "action": "appended" if append else "written",
        "size_bytes": target.stat().st_size,
    }


def _assert_no_overlap(src: Path, dst: Path) -> None:
    if src == dst or dst in src.parents or (src.is_dir() and src in dst.parents):
        raise ValueError("Origem e destino se sobrepõem.")
    if dst.exists() and src.is_dir() != dst.is_dir():
        raise ValueError("Não é permitido substituir arquivo por diretório ou vice-versa.")


def fs_copy(
    policy: PolicyConfig,
    source: str,
    destination: str,
    *,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Copia arquivo ou pasta estritamente entre pastas liberadas."""
    src = policy.validate_filesystem_path(source, allow_directory=True)
    dst = policy.validate_filesystem_path(destination, allow_directory=True)
    if not src.exists():
        raise FileNotFoundError(f"Origem não encontrada: {src}")
    _assert_no_overlap(src, dst)
    if dst.exists() and not overwrite:
        raise FileExistsError(f"Destino já existe: {dst}. Informe overwrite=True para substituir.")

    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_file():
        shutil.copy2(str(src), str(dst))
    else:
        shutil.copytree(str(src), str(dst), dirs_exist_ok=overwrite, symlinks=False)
    return {"copied_from": str(src), "copied_to": str(dst)}


def fs_move(
    policy: PolicyConfig,
    source: str,
    destination: str,
    *,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Move ou renomeia arquivo/pasta estritamente entre pastas liberadas."""
    src = policy.validate_filesystem_path(source, allow_directory=True)
    dst = policy.validate_filesystem_path(destination, allow_directory=True)
    if not src.exists():
        raise FileNotFoundError(f"Origem não encontrada: {src}")
    _assert_no_overlap(src, dst)
    if dst.exists() and not overwrite:
        raise FileExistsError(f"Destino já existe: {dst}. Informe overwrite=True para substituir.")

    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() and overwrite:
        # Envia o destino antigo para a Lixeira antes de mover (sempre reversível)
        send_to_recycle_bin(dst)
    shutil.move(str(src), str(dst))
    return {"moved_from": str(src), "moved_to": str(dst)}


def send_to_recycle_bin(target: Path) -> None:
    """Envia arquivo ou pasta exclusivamente para a Lixeira do Windows (FOF_ALLOWUNDO)."""
    if not target.exists():
        raise FileNotFoundError(f"Caminho não encontrado: {target}")

    op = SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    # SHFileOperationW exige lista terminada por duplo caractere nulo (\0\0)
    op.pFrom = f"{target}\0\0"
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    op.fAnyOperationsAborted = False
    op.hNameMappings = None
    op.lpszProgressTitle = None

    rc = int(shell32.SHFileOperationW(ctypes.byref(op)))
    if rc != 0 or op.fAnyOperationsAborted:
        raise OSError(f"Falha ao enviar para a Lixeira do Windows (SHFileOperationW rc={rc}): {target}")


def validate_recycle_target(policy: PolicyConfig, path: str) -> Path:
    """Valida caminho para envio à Lixeira antes de abrir o diálogo Tier 2."""
    target = policy.validate_filesystem_path(path, allow_directory=True)
    norm_target = os.path.normcase(str(target))
    for allowed_root in policy.allowed_directories:
        if norm_target == os.path.normcase(os.path.realpath(str(allowed_root))):
            raise PolicyViolationError(
                f"Não é permitido enviar a pasta raiz liberada ({allowed_root}) para a Lixeira."
            )
    if not target.exists():
        raise FileNotFoundError(f"Caminho não encontrado: {target}")
    return target


def fs_delete_to_recycle_bin(policy: PolicyConfig, path: str) -> dict[str, Any]:
    """Remove item enviando SEMPRE para a Lixeira do Windows (nunca exclusão permanente)."""
    target = validate_recycle_target(policy, path)
    send_to_recycle_bin(target)
    return {"recycled": str(target), "reversible": True}
