"""Safe extraction of uploaded zip archives (zip-slip, bomb and symlink protection)."""

from __future__ import annotations

import io
import stat
import zipfile
from pathlib import Path, PurePosixPath

MAX_FILES = 20_000
MAX_TOTAL_BYTES = 200 * 1024 * 1024
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_RATIO = 200  # compressed -> uncompressed per member


class ArchiveError(ValueError):
    """The archive is unsafe or malformed."""


def _check_name(name: str) -> PurePosixPath:
    if "\x00" in name or "\\" in name:
        raise ArchiveError(f"unsafe path in archive: {name!r}")
    p = PurePosixPath(name)
    if p.is_absolute() or (p.parts and ":" in p.parts[0]) or ".." in p.parts:
        raise ArchiveError(f"unsafe path in archive: {name!r}")
    return p


def extract_zip(
    data: bytes,
    dest: Path,
    max_files: int = MAX_FILES,
    max_total: int = MAX_TOTAL_BYTES,
    max_file: int = MAX_FILE_BYTES,
) -> int:
    """Extract into dest (which must exist). Returns the number of files written."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ArchiveError("not a valid zip archive") from exc
    infos = zf.infolist()
    if len(infos) > max_files:
        raise ArchiveError(f"archive has too many entries ({len(infos)} > {max_files})")
    total = sum(i.file_size for i in infos)
    if total > max_total:
        raise ArchiveError(f"archive expands to {total} bytes (limit {max_total})")
    dest = dest.resolve()
    written = 0
    for info in infos:
        rel = _check_name(info.filename)
        mode = info.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise ArchiveError(f"symlinks are not allowed: {info.filename!r}")
        if info.flag_bits & 0x1:
            raise ArchiveError("encrypted archives are not supported")
        if info.is_dir():
            (dest / rel).mkdir(parents=True, exist_ok=True)
            continue
        if info.file_size > max_file:
            raise ArchiveError(f"file too large: {info.filename!r}")
        if (
            info.compress_size
            and info.file_size / info.compress_size > MAX_RATIO
            and info.file_size > 1_000_000
        ):
            raise ArchiveError(f"suspicious compression ratio: {info.filename!r}")
        target = (dest / rel).resolve()
        if dest != target and dest not in target.parents:
            raise ArchiveError(f"unsafe path in archive: {info.filename!r}")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            # stream with a hard cap: the header size can lie
            with zf.open(info) as src, open(target, "wb") as out:
                remaining = max_file
                while chunk := src.read(65536):
                    remaining -= len(chunk)
                    if remaining < 0:
                        raise ArchiveError(f"file too large: {info.filename!r}")
                    out.write(chunk)
        except (OSError, zipfile.BadZipFile, RuntimeError, EOFError, ValueError) as exc:
            if isinstance(exc, ArchiveError):
                raise
            raise ArchiveError(f"cannot extract {info.filename!r}: {type(exc).__name__}") from exc
        written += 1
    return written
