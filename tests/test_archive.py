import io
import stat
import zipfile

import pytest

from securepipe.archive import ArchiveError, extract_zip


def make_zip(entries: dict[str, bytes | str], symlink: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(info, "/etc/passwd")
    return buf.getvalue()


def test_extracts_normal_archive(tmp_path):
    n = extract_zip(make_zip({"a/b.txt": "hi", "c.txt": "yo"}), tmp_path)
    assert n == 2 and (tmp_path / "a" / "b.txt").read_text() == "hi"


@pytest.mark.parametrize(
    "name", ["../evil.txt", "a/../../evil.txt", "/abs.txt", "C:/win.txt", "a\\..\\evil.txt"]
)
def test_path_traversal_rejected(tmp_path, name):
    with pytest.raises(ArchiveError, match="unsafe path"):
        extract_zip(make_zip({name: "x"}), tmp_path)
    assert not (tmp_path.parent / "evil.txt").exists()


def test_symlink_rejected(tmp_path):
    with pytest.raises(ArchiveError, match="symlink"):
        extract_zip(make_zip({"a.txt": "x"}, symlink="link"), tmp_path)


def test_limits(tmp_path):
    with pytest.raises(ArchiveError, match="too many"):
        extract_zip(make_zip({f"{i}.txt": "x" for i in range(5)}), tmp_path, max_files=3)
    with pytest.raises(ArchiveError, match="expands"):
        extract_zip(make_zip({"a": "x" * 1000}), tmp_path, max_total=100)
    with pytest.raises(ArchiveError, match="too large"):
        extract_zip(make_zip({"a": "x" * 1000}), tmp_path, max_file=100)


def test_zip_bomb_ratio_rejected(tmp_path):
    bomb = make_zip({"zeros.bin": b"\x00" * 20_000_000})
    assert len(bomb) < 100_000
    with pytest.raises(ArchiveError, match="ratio"):
        extract_zip(bomb, tmp_path)


@pytest.mark.parametrize("junk", [b"", b"not a zip", b"PK\x03\x04" + b"\x00" * 50])
def test_malformed_archive(tmp_path, junk):
    with pytest.raises(ArchiveError, match="not a valid zip"):
        extract_zip(junk, tmp_path)


def test_unextractable_names_become_archive_errors(tmp_path):
    # '<' and '>' are illegal on Windows, reserved names are illegal there too; on POSIX this
    # extracts fine, so only assert that nothing other than ArchiveError can escape.
    try:
        extract_zip(make_zip({"bad<name>.txt": "x", "NUL.txt": "x", "a/CON": "y"}), tmp_path)
    except ArchiveError:
        pass
