import errno
import io
import json
import os
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

# Ensure repo root on path for `import lootserve`
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import lootserve as ls  # noqa: E402

# ---------- Minimal HTTP I/O harness (no real sockets) ----------


class FakeConn:
    def __init__(self, request_bytes: bytes):
        self.r = io.BytesIO(request_bytes)
        self.w = io.BytesIO()

    def makefile(self, mode, buffering=None):
        if "r" in mode:
            return self.r
        return self.w

    def sendall(self, data):
        self.w.write(data)

    def close(self):
        pass


class DummyServer:
    pass


def run_raw(handler_cls, raw: bytes):
    conn = FakeConn(raw)
    handler_cls(conn, ("127.0.0.1", 12345), DummyServer())
    data = conn.w.getvalue()
    head, _, body = data.partition(b"\r\n\r\n")
    status_line = head.splitlines()[0].decode(errors="ignore") if head else ""
    headers = {}
    for line in head.splitlines()[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.decode().strip()] = v.decode().strip()
    return status_line, headers, body


def http_request(method: str, path: str, headers: dict = None, body: bytes = b"") -> bytes:
    headers = headers or {}
    lines = [f"{method} {path} HTTP/1.0\r\n"]
    for k, v in headers.items():
        lines.append(f"{k}: {v}\r\n")
    lines.append("\r\n")
    return "".join(lines).encode() + body


def put(handler, path, data: bytes, length=None):
    return run_raw(
        handler, http_request("PUT", path, {"Content-Length": str(len(data) if length is None else length)}, data)
    )


def multipart(parts, boundary="----b"):
    """Build a multipart/form-data request body from (field, filename or None, bytes) tuples."""
    out = b""
    for field, filename, data in parts:
        disposition = f'form-data; name="{field}"' + (f'; filename="{filename}"' if filename is not None else "")
        out += f"--{boundary}\r\nContent-Disposition: {disposition}\r\n\r\n".encode() + data + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return out, {"Content-Type": f"multipart/form-data; boundary={boundary}", "Content-Length": str(len(out))}


def post_multipart(handler, parts, **kw):
    body, headers = multipart(parts, **kw)
    return run_raw(handler, http_request("POST", "/upload", headers, body))


@pytest.fixture
def dirs(tmp_path):
    """A served directory and a separate upload directory."""
    served = tmp_path / "served"
    served.mkdir()
    return served, tmp_path / "uploads"


def upload_handler(dirs, **kw):
    served, uploads = dirs
    kw.setdefault("max_upload_mb", 1)
    return ls.make_handler(False, None, upload_enabled=True, upload_dir=str(uploads), directory=str(served), **kw)


class FakeServer:
    """Stands in for the real server in main(): records its arguments and exits immediately."""

    instances = []

    def __init__(self, addr, handler):
        self.addr = addr
        self.handler = handler
        self.server_address = (addr[0], 55555 if addr[1] == 0 else addr[1])
        FakeServer.instances.append(self)

    def serve_forever(self):
        raise KeyboardInterrupt

    def server_close(self):
        pass


@pytest.fixture
def run_main(monkeypatch, capsys):
    """Run main() with the given CLI arguments; returns (stdout, fake server)."""
    FakeServer.instances = []
    monkeypatch.setattr(ls, "ReusableThreadingHTTPServer", FakeServer)
    monkeypatch.setattr(ls, "get_display_ip", lambda h, i: h if h not in ("0.0.0.0", None) else "127.0.0.1")
    monkeypatch.setattr(ls, "_get_ip_by_iface_linux", lambda i: "")

    def _run(*argv):
        monkeypatch.setattr(sys, "argv", ["lootserve.py", *argv])
        ls.main()
        return capsys.readouterr().out, FakeServer.instances[-1]

    return _run


# ---------- Helpers / Style / Utilities ----------


def test_style_and_use_color(monkeypatch):
    monkeypatch.setattr(ls.sys.stdout, "isatty", lambda: True)
    assert ls.use_color(False) is True
    assert ls.use_color(True) is False
    s = ls.Sty(True)
    assert all((s.B, s.D, s.CY, s.GR, s.YL, s.MG, s.BL))
    assert s.icon("X") == "X "
    plain = ls.Sty(False)
    assert plain.B == "" and plain.icon("X") == ""


def test_helpers_and_size():
    assert ls.cmd_quote('a b"c') == '"a b""c"'
    assert ls.ps_literal("a'b") == "'a''b'"
    assert ls.single_quote_literal("a'b\\c") == "a\\'b\\\\c"
    assert ls.human_size(999) == "999 B"
    assert "GB" in ls.human_size(5 * 1024**3)
    assert "PB" in ls.human_size(5 * 1024**5)


def test_get_display_ip_variants(monkeypatch):
    assert ls.get_display_ip("10.1.2.3", "eth0") == "10.1.2.3"
    monkeypatch.setattr(ls, "_get_ip_by_iface_linux", lambda i: "10.9.9.9")
    assert ls.get_display_ip("0.0.0.0", "tun0") == "10.9.9.9"

    # Fallback to 127.0.0.1
    class DummySock:
        def connect(self, *a, **kw):
            raise OSError("no net")

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(ls.socket, "socket", lambda *a, **kw: DummySock())
    monkeypatch.setattr(ls, "_get_ip_by_iface_linux", lambda i: "")
    assert ls.get_display_ip("0.0.0.0", "any") == "127.0.0.1"


def test_iface_linux_success_and_error(monkeypatch):
    class FcntlOK:
        def ioctl(self, fd, req, ifreq):
            return bytes([0]) * 20 + bytes([1, 2, 3, 4]) + bytes([0]) * 8

    monkeypatch.setitem(sys.modules, "fcntl", FcntlOK())
    assert ls._get_ip_by_iface_linux("eth0") == "1.2.3.4"

    class FcntlBad:
        def ioctl(self, *a, **kw):
            raise OSError("boom")

    monkeypatch.setitem(sys.modules, "fcntl", FcntlBad())
    assert ls._get_ip_by_iface_linux("eth0") == ""


def test_iface_lookup_without_fcntl(monkeypatch):
    # Windows has no fcntl: the lookup must fall back instead of crashing
    monkeypatch.setitem(sys.modules, "fcntl", None)
    assert ls._get_ip_by_iface_linux("tun0") == ""
    assert ls.get_display_ip("10.0.0.5", "tun0") == "10.0.0.5"


def test_is_within(tmp_path, monkeypatch):
    sub = tmp_path / "a" / "b"
    sub.mkdir(parents=True)
    assert ls.is_within(str(sub), str(tmp_path))
    assert ls.is_within(str(tmp_path), str(tmp_path))
    assert not ls.is_within(str(tmp_path), str(sub))
    assert not ls.is_within(str(tmp_path / "ab"), str(tmp_path / "a"))
    monkeypatch.setattr(ls.os.path, "commonpath", lambda paths: (_ for _ in ()).throw(ValueError("x")))
    assert not ls.is_within(str(sub), str(tmp_path))


def test_linux_windows_cmds_and_one_liner():
    url = "http://127.0.0.1/f.txt"
    assert "wget" in ls.one_liner("linux", url, "f.txt")
    assert "powershell" in ls.one_liner("windows", url, "f.txt")
    with pytest.raises(ValueError):
        ls.one_liner("macos", url, "f.txt")
    assert any("| bash" in c for c in ls.linux_cmds(url, "f.sh"))
    # Silent mode
    assert "wget -q" in ls.one_liner("linux", url, "f.txt", silent=True)
    assert "DownloadFile" in ls.one_liner("windows", url, "f.txt", silent=True)


def test_snippets_richer():
    wc = "\n".join(ls.win_cmds("http://h/f", "f"))
    assert "certutil -urlcache" in wc and "Start-BitsTransfer" in wc and "bitsadmin" in wc
    lc = "\n".join(ls.linux_cmds("http://h/f", "f"))
    assert "aria2c" in lc and "axel" in lc and "perl -MLWP::Simple" in lc


# ---------- Listing output ----------


def test_print_listing_and_blocks(tmp_path, capsys):
    (tmp_path / "a.txt").write_text("x")
    ls.print_listing(ls.Sty(False), "127.0.0.1", 1, str(tmp_path), client=None, full=True, recursive=False)
    out = capsys.readouterr().out
    assert "Linux:" in out and "Windows:" in out
    ls.print_file_block(ls.Sty(False), "http://h/f", "f", 1000, client="linux", compact=False, download_name="f")
    assert "wget -O" in capsys.readouterr().out
    # Empty directory message
    empty = tmp_path / "empty"
    empty.mkdir()
    ls.print_listing(ls.Sty(False), "127.0.0.1", 1, str(empty), client=None, full=False, recursive=False)
    assert "No files in the served directory" in capsys.readouterr().out


@pytest.mark.parametrize(
    "client, full, expected",
    [
        (None, False, "Available files (compact) · Linux & Windows one-liners"),
        (None, True, "Available files (full) · Linux & Windows commands"),
        ("linux", False, "Available files (compact) · commands for linux"),
        ("windows", True, "Available files (full) · commands for windows"),
    ],
)
def test_listing_title_matches_mode(tmp_path, capsys, client, full, expected):
    (tmp_path / "a.txt").write_text("x")
    ls.print_listing(ls.Sty(False), "127.0.0.1", 1, str(tmp_path), client=client, full=full, recursive=False)
    assert expected in capsys.readouterr().out


def test_print_listing_compact_dual(tmp_path, capsys):
    (tmp_path / "a.txt").write_text("x")
    ls.print_listing(ls.Sty(False), "127.0.0.1", 1, str(tmp_path), client=None, full=False, recursive=False)
    out = capsys.readouterr().out
    assert "Linux:" in out and "Windows:" in out and "a.txt" in out


def test_print_file_block_windows_full(capsys):
    ls.print_file_block(ls.Sty(False), "http://h/f", "f", 1000, client="windows", compact=False, download_name="f")
    out = capsys.readouterr().out
    assert "Windows (CMD/PowerShell):" in out and "iwr -UseBasicParsing" in out


def test_print_file_block_compact_branches(capsys):
    ls.print_file_block(ls.Sty(False), "http://h/f", "f", 1000, client="linux", compact=True, download_name="f")
    ls.print_file_block(ls.Sty(False), "http://h/f", "f", 1000, client="windows", compact=True, download_name="f")
    out = capsys.readouterr().out
    assert "wget -O" in out and "iwr -UseBasicParsing" in out


def test_compact_dual_direct(capsys):
    ls.print_file_block_compact_dual(ls.Sty(False), "http://h/file", "file", 1234, "file", silent=False)
    out = capsys.readouterr().out
    assert "Linux:" in out and "Windows:" in out


def test_silent_mode(tmp_path, capsys):
    (tmp_path / "test.txt").write_text("x")
    ls.print_listing(
        ls.Sty(False), "127.0.0.1", 1, str(tmp_path), client=None, full=False, recursive=False, silent=True
    )
    out = capsys.readouterr().out
    assert "wget -q" in out and "DownloadFile" in out
    ls.print_file_block(
        ls.Sty(False), "http://h/f", "f", 1000, client="linux", compact=True, download_name="f", silent=True
    )
    assert "wget -q" in capsys.readouterr().out
    ls.print_file_block(
        ls.Sty(False), "http://h/f", "f", 1000, client="windows", compact=True, download_name="f", silent=True
    )
    assert "DownloadFile" in capsys.readouterr().out


def test_list_regular_files_error_paths(tmp_path, monkeypatch):
    (tmp_path / "f.txt").write_text("x")
    sub = tmp_path / "s"
    sub.mkdir()
    (sub / "b.bin").write_bytes(b"1")
    monkeypatch.setattr(ls.os.path, "getsize", lambda p: (_ for _ in ()).throw(OSError("fail")))
    files = ls.list_regular_files(str(tmp_path), recursive=False)
    assert files == [("f.txt", 0)]
    files_rec = ls.list_regular_files(str(tmp_path), recursive=True)
    assert any(name.endswith("b.bin") and size == 0 for name, size in files_rec)


def test_recursive_listing_skips_excluded_dir(tmp_path):
    (tmp_path / "tool.sh").write_text("x")
    (tmp_path / "uploads").mkdir()
    (tmp_path / "uploads" / "loot.txt").write_text("secret")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "notes.txt").write_text("x")
    names = [n for n, _ in ls.list_regular_files(str(tmp_path), recursive=True, exclude=str(tmp_path / "uploads"))]
    assert names == ["tool.sh", os.path.join("docs", "notes.txt")]
    assert len(ls.list_regular_files(str(tmp_path), recursive=True)) == 3


# ---------- Static serving ----------


def test_get_serves_configured_directory_without_chdir(dirs):
    served, _ = dirs
    (served / "tool.txt").write_text("PAYLOAD")
    before = os.getcwd()
    Handler = ls.make_handler(False, None, directory=str(served))
    status, headers, body = run_raw(Handler, http_request("GET", "/tool.txt"))
    assert "200" in status and body == b"PAYLOAD"
    assert headers["Server"] == f"lootserve/{ls.__version__}"
    status, _, body = run_raw(Handler, http_request("GET", "/"))
    assert "200" in status and b"tool.txt" in body
    assert os.getcwd() == before


def test_get_upload_form_hides_local_path(dirs):
    _, uploads = dirs
    status, _, body = run_raw(upload_handler(dirs), http_request("GET", "/upload"))
    assert "200" in status and b"File Upload" in body
    assert str(uploads).encode() not in body and b"Destination" not in body


def test_get_upload_falls_through_when_uploads_disabled(dirs):
    served, _ = dirs
    Handler = ls.make_handler(False, None, upload_enabled=False, directory=str(served))
    status, _, _ = run_raw(Handler, http_request("GET", "/upload"))
    assert "404" in status
    # A real file named "upload" must stay downloadable
    (served / "upload").write_text("real file")
    status, _, body = run_raw(Handler, http_request("GET", "/upload"))
    assert "200" in status and body == b"real file"


def test_upload_dir_is_not_served_back(tmp_path):
    served = tmp_path / "served"
    uploads = served / "uploads"
    uploads.mkdir(parents=True)
    (uploads / "loot.txt").write_text("secret")
    (served / "tool.txt").write_text("ok")
    Handler = ls.make_handler(False, None, upload_enabled=True, upload_dir=str(uploads), directory=str(served))
    for path in ("/uploads/loot.txt", "/uploads/", "/uploads"):
        status, _, body = run_raw(Handler, http_request("GET", path))
        assert "404" in status and b"secret" not in body
    assert "404" in run_raw(Handler, http_request("HEAD", "/uploads/loot.txt"))[0]
    assert "200" in run_raw(Handler, http_request("GET", "/tool.txt"))[0]
    # With uploads off it is an ordinary subdirectory
    Plain = ls.make_handler(False, None, upload_enabled=False, upload_dir=str(uploads), directory=str(served))
    assert run_raw(Plain, http_request("GET", "/uploads/loot.txt"))[2] == b"secret"
    # Explicitly uploading into the served directory keeps files downloadable
    Shared = ls.make_handler(False, None, upload_enabled=True, upload_dir=str(served), directory=str(served))
    assert run_raw(Shared, http_request("GET", "/uploads/loot.txt"))[2] == b"secret"


# ---------- Uploads: PUT / raw POST ----------


def test_uploads_disabled_rejects_writes(dirs):
    served, _ = dirs
    Handler = ls.make_handler(False, None, upload_enabled=False, directory=str(served))
    for method in ("PUT", "POST"):
        status, _, body = run_raw(Handler, http_request(method, "/x.bin", {"Content-Length": "1"}, b"x"))
        assert "405" in status and json.loads(body.decode())["status"] == "error"
    assert not (served / "x.bin").exists()


def test_put_ok_and_errors(dirs, monkeypatch):
    _, uploads = dirs
    Handler = upload_handler(dirs)
    # OK
    status, headers, body = put(Handler, "/d/x.bin", b"DATA")
    out = json.loads(body.decode())
    assert "201" in status and out["status"] == "ok" and out["size"] == 4 and out["path"] == "/d/x.bin"
    assert headers["Content-Length"] == str(len(body))
    assert (uploads / "d" / "x.bin").read_bytes() == b"DATA"
    # Incomplete body
    status, _, body = put(Handler, "/inc.bin", b"abc", length=10)
    assert "400" in status and json.loads(body.decode())["status"] == "error"
    # Missing length
    assert "411" in run_raw(Handler, http_request("PUT", "/m.bin"))[0]
    # Invalid / negative length
    assert "400" in put(Handler, "/m2.bin", b"x", length="abc")[0]
    assert "400" in put(Handler, "/m3.bin", b"x", length=-5)[0]
    # Too large
    assert "413" in put(Handler, "/big.bin", b"x", length=2 * 1024 * 1024)[0]
    # Forbidden paths
    assert "403" in put(Handler, "/../../evil.txt", b"x")[0]
    assert "403" in put(Handler, "/.", b"x")[0]
    assert "403" in put(Handler, "/a%00b", b"x")[0]
    # Invalid trailing slash path
    assert "400" in put(Handler, "/dir/", b"")[0]
    # Finalize failure
    monkeypatch.setattr(os, "replace", lambda a, b: (_ for _ in ()).throw(OSError("x")))
    assert "500" in put(Handler, "/z.bin", b"X")[0]
    monkeypatch.undo()
    # Nothing but the successful upload is left behind (no temp files, nothing outside the root)
    assert sorted(p.name for p in uploads.rglob("*")) == ["d", "x.bin"]
    assert sorted(p.name for p in uploads.parent.iterdir()) == ["served", "uploads"]


def test_uploads_never_touch_the_served_directory(dirs):
    served, uploads = dirs
    (served / "linpeas.sh").write_text("ORIGINAL")
    Handler = upload_handler(dirs)
    assert "201" in put(Handler, "/linpeas.sh", b"EVIL")[0]
    assert "201" in put(Handler, "/.ssh/authorized_keys", b"KEY")[0]
    assert (served / "linpeas.sh").read_text() == "ORIGINAL"
    assert not (served / ".ssh").exists()
    assert (uploads / ".ssh" / "authorized_keys").read_bytes() == b"KEY"


def test_default_upload_dir_is_separate_from_served_dir(dirs, monkeypatch):
    served, _ = dirs
    monkeypatch.chdir(served.parent)
    Handler = ls.make_handler(False, None, upload_enabled=True, directory=str(served))
    assert "201" in put(Handler, "/loot.bin", b"x")[0]
    assert (served.parent / "uploads" / "loot.bin").exists()
    assert list(served.iterdir()) == []


def test_existing_files_are_kept_by_default(dirs):
    _, uploads = dirs
    Handler = upload_handler(dirs)
    saved = [json.loads(put(Handler, "/loot.tar.gz", data)[2].decode())["saved"] for data in (b"one", b"two", b"three")]
    assert saved == ["loot.tar.gz", "loot.tar.1.gz", "loot.tar.2.gz"]
    assert (uploads / "loot.tar.gz").read_bytes() == b"one"
    assert (uploads / "loot.tar.2.gz").read_bytes() == b"three"


def test_overwrite_flag_replaces_existing_files(dirs):
    _, uploads = dirs
    Handler = upload_handler(dirs, overwrite=True)
    put(Handler, "/loot.bin", b"one")
    out = json.loads(put(Handler, "/loot.bin", b"two")[2].decode())
    assert out["saved"] == "loot.bin"
    assert (uploads / "loot.bin").read_bytes() == b"two"
    assert [p.name for p in uploads.iterdir()] == ["loot.bin"]


def test_upload_cannot_escape_through_symlink(dirs, tmp_path):
    _, uploads = dirs
    outside = tmp_path / "outside"
    outside.mkdir()
    uploads.mkdir()
    try:
        (uploads / "link").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    Handler = upload_handler(dirs)
    assert "403" in put(Handler, "/link/evil.txt", b"x")[0]
    assert list(outside.iterdir()) == []


def test_upload_limit_zero_or_none_means_unlimited(dirs):
    for value in (0, None):
        Handler = upload_handler(dirs, max_upload_mb=value)
        assert "201" in put(Handler, "/big.bin", b"x" * (2 * 1024 * 1024))[0]


def test_post_raw_ok_and_errors(dirs, monkeypatch):
    _, uploads = dirs
    Handler = upload_handler(dirs)

    def post(path, headers, body=b"X"):
        return run_raw(Handler, http_request("POST", path, headers, body))

    # OK via header and via query string
    status, _, body = post("/raw", {"X-Filename": "r.txt", "Content-Length": "3"}, b"RAW")
    assert "201" in status and json.loads(body.decode()) == {
        "status": "ok",
        "method": "POST",
        "saved": "r.txt",
        "size": 3,
    }
    assert "201" in post("/raw?filename=q%20q.txt", {"Content-Length": "1"})[0]
    assert (uploads / "q q.txt").exists()
    # Missing filename
    assert "400" in post("/raw", {"Content-Length": "1"})[0]
    # Missing / invalid length
    assert "411" in post("/raw", {"X-Filename": "x"})[0]
    assert "400" in post("/raw", {"X-Filename": "x", "Content-Length": "abc"})[0]
    # Too large
    assert "413" in post("/raw", {"X-Filename": "x", "Content-Length": str(2 * 1024 * 1024)})[0]
    # Forbidden filename
    assert "403" in post("/raw?filename=../bad.txt", {"Content-Length": "1"})[0]
    assert "403" in post("/raw", {"X-Filename": "..%2Fbad.txt", "Content-Length": "1"})[0]
    # Finalize failure
    monkeypatch.setattr(os, "replace", lambda a, b: (_ for _ in ()).throw(OSError("x")))
    status, _, body = post("/raw", {"X-Filename": "f.bin", "Content-Length": "1"})
    assert "500" in status and str(uploads) not in body.decode()


# ---------- Uploads: multipart ----------


def test_post_multipart_ok(dirs):
    _, uploads = dirs
    Handler = upload_handler(dirs)
    binary = bytes(range(256)) * 40 + b"\r\n--not-a-boundary\r\n" + b"\r\n\r\n" + b"tail\r"
    status, _, body = post_multipart(
        Handler,
        [
            ("note", None, b"just a text field"),
            ("file", "m.txt", b"HELLO"),
            ("file2", "blob.bin", binary),
            ("empty", "empty.bin", b""),
        ],
    )
    out = json.loads(body.decode())
    assert "200" in status and out["status"] == "ok" and out["count"] == 3
    assert [s["filename"] for s in out["saved"]] == ["m.txt", "blob.bin", "empty.bin"]
    assert out["saved"][0] == {"field": "file", "filename": "m.txt", "bytes": 5, "saved": "m.txt"}
    assert (uploads / "m.txt").read_bytes() == b"HELLO"
    assert (uploads / "blob.bin").read_bytes() == binary
    assert (uploads / "empty.bin").read_bytes() == b""


@pytest.mark.parametrize("line_max", [80, 81, 82, 83, 200])
def test_multipart_survives_read_splits(dirs, monkeypatch, line_max):
    # Shrink the read size (still longer than any header/boundary line) so that content
    # lines are split mid-line, between CR and LF, and right before boundary-looking text.
    _, uploads = dirs
    monkeypatch.setattr(ls, "_LINE_MAX", line_max)
    payload = b"".join(
        b"x" * (80 - pad) + tail
        for pad in range(4)
        for tail in (b"\r\n", b"\r", b"\n", b"\r\r\n", b"------b--\r\n", b"\r\n------b-\r\n", b"------b\r\n")
    ) + bytes(range(256))
    status, _, _ = post_multipart(upload_handler(dirs), [("f", "p.bin", payload), ("g", "q.bin", b"Q")])
    assert "200" in status
    assert (uploads / "p.bin").read_bytes() == payload
    assert (uploads / "q.bin").read_bytes() == b"Q"


def test_multipart_filenames_are_flattened(dirs):
    served, uploads = dirs
    Handler = upload_handler(dirs)
    status, _, body = post_multipart(
        Handler,
        [("a", "../../evil.txt", b"1"), ("b", "C:\\Users\\victim\\ntds.dit", b"2"), ("c", "relatório.txt", b"3")],
    )
    assert "200" in status
    assert [s["saved"] for s in json.loads(body.decode())["saved"]] == ["evil.txt", "ntds.dit", "relatório.txt"]
    assert sorted(p.name for p in uploads.iterdir()) == ["evil.txt", "ntds.dit", "relatório.txt"]
    assert sorted(p.name for p in uploads.parent.iterdir()) == ["served", "uploads"]
    # A name that resolves to the upload root itself is refused
    assert "403" in post_multipart(Handler, [("a", "..", b"1")])[0]


def test_multipart_limit_applies_to_whole_request(dirs):
    _, uploads = dirs
    Handler = upload_handler(dirs, max_upload_mb=1)
    blob = b"A" * (400 * 1024)
    status, _, _ = post_multipart(Handler, [(f"f{i}", f"p{i}.bin", blob) for i in range(3)])
    assert "413" in status
    assert not uploads.exists()
    assert "200" in post_multipart(Handler, [("f", "ok.bin", blob)])[0]


def test_multipart_errors(dirs):
    _, uploads = dirs
    Handler = upload_handler(dirs)

    def post(headers, body=b""):
        return run_raw(Handler, http_request("POST", "/upload", headers, body))

    # Not multipart / no boundary
    assert "400" in post({"Content-Type": "text/plain", "Content-Length": "0"})[0]
    assert "400" in post({"Content-Type": "multipart/form-data", "Content-Length": "0"})[0]
    # Missing length
    assert "411" in post({"Content-Type": "multipart/form-data; boundary=x"})[0]
    # Empty body, no boundary line, truncated part, endless headers
    ok_body, headers = multipart([("f", "t.bin", b"DATA")])
    for bad in (b"", b"garbage\r\n", ok_body[:-12], b"------b\r\n" + b"X-H: 1\r\n" * 40 + b"\r\n"):
        status, _, body = post({**headers, "Content-Length": str(len(bad))}, bad)
        assert "400" in status and "Malformed multipart" in json.loads(body.decode())["message"]
    # Declared length shorter than the real body
    assert "400" in post({**headers, "Content-Length": "20"}, ok_body)[0]
    assert not uploads.exists() or list(uploads.iterdir()) == []
    # A body with only the closing boundary is valid and saves nothing
    status, _, body = post({**headers, "Content-Length": "11"}, b"------b--\r\n")
    assert "200" in status and json.loads(body.decode())["count"] == 0


# ---------- Logging ----------


def make_log_handler(tmp_path, **kw):
    h = object.__new__(ls.make_handler(**kw))
    h.client_address = ("1.2.3.4", 1)
    h.log_date_time_string = lambda: "t"
    return h


def test_logging_destinations(tmp_path):
    log = tmp_path / "x.log"

    def emit(**kw):
        with redirect_stdout(io.StringIO()) as buf:
            make_log_handler(tmp_path, **kw).log_message("GET %s %s", "/", 200)
        return buf.getvalue()

    assert emit(verbose=False, logfile=None) == ""
    assert "1.2.3.4" in emit(verbose=True, logfile=None)
    # logfile only: file, not stdout
    assert emit(verbose=False, logfile=str(log)) == ""
    assert log.read_text().count("1.2.3.4") == 1
    # verbose + logfile: both, as the banner promises
    assert "1.2.3.4" in emit(verbose=True, logfile=str(log))
    assert log.read_text().count("1.2.3.4") == 2


def test_logging_falls_back_to_stdout(tmp_path, monkeypatch):
    import builtins

    monkeypatch.setattr(builtins, "open", lambda *a, **kw: (_ for _ in ()).throw(OSError("fail")))
    with redirect_stdout(io.StringIO()) as buf:
        make_log_handler(tmp_path, verbose=False, logfile=str(tmp_path / "x.log")).log_message("Z")
    assert "1.2.3.4" in buf.getvalue()


def test_log_escapes_control_characters(dirs):
    served, _ = dirs
    Handler = ls.make_handler(True, None, directory=str(served))
    with redirect_stdout(io.StringIO()) as buf:
        run_raw(Handler, b"GET /\x1b[2J\x1b[31mFAKE\\ HTTP/1.0\r\n\r\n")
    logged = buf.getvalue()
    assert "\\x1b[2J\\x1b[31mFAKE\\\\" in logged
    # Only the newline that ends each log line survives unescaped
    assert logged.endswith("\n") and all(ord(c) >= 0x20 for c in logged.replace("\n", ""))


# ---------- Server selection and main() ----------


def port_server(busy=(), denied=(), dynamic=55555):
    class Server:
        def __init__(self, addr, handler):
            host, port = addr
            if port in busy or port in denied:
                e = OSError()
                e.errno = errno.EADDRINUSE if port in busy else errno.EACCES
                raise e
            self.server_address = (host, dynamic if port == 0 else port)

    return Server


def test_start_server_port_fallback(monkeypatch, capsys):
    monkeypatch.setattr(ls, "ReusableThreadingHTTPServer", port_server(busy=(8000, 8080)))
    _, port = ls.start_server_with_port_selection("127.0.0.1", 8000, object, ls.Sty(False))
    out = capsys.readouterr().out
    assert port == 80 and "already in use" in out and "Using alternative port 80" in out


def test_start_server_dynamic_when_all_busy(monkeypatch, capsys):
    monkeypatch.setattr(ls, "ReusableThreadingHTTPServer", port_server(busy=ls.DEFAULT_PORT_CANDIDATES))
    _, port = ls.start_server_with_port_selection("127.0.0.1", None, object, ls.Sty(False))
    assert port == 55555 and "Using dynamic port" in capsys.readouterr().out


def test_start_server_permission_denied_then_ok(monkeypatch, capsys):
    monkeypatch.setattr(ls, "ReusableThreadingHTTPServer", port_server(denied=(80,)))
    _, port = ls.start_server_with_port_selection("127.0.0.1", 80, object, ls.Sty(False))
    assert "Permission denied" in capsys.readouterr().out and port == 8000


def test_start_server_unexpected_error_propagates(monkeypatch):
    def boom(addr, handler):
        raise OSError(errno.EADDRNOTAVAIL, "bad address")

    monkeypatch.setattr(ls, "ReusableThreadingHTTPServer", boom)
    with pytest.raises(OSError):
        ls.start_server_with_port_selection("203.0.113.1", 8000, object, ls.Sty(False))


def test_main_basic(tmp_path, run_main):
    (tmp_path / "a.txt").write_text("x")
    before = os.getcwd()
    out, server = run_main("-d", str(tmp_path), "-p", "8000")
    assert "Server" in out and "URL: http://127.0.0.1:8000/" in out and "a.txt" in out
    assert f"Directory: {os.path.realpath(tmp_path)}" in out
    assert "Uploads:" not in out and "Access log" not in out
    assert os.getcwd() == before
    # Not a TTY: no colors and no emojis
    assert "\033[" not in out and not any(e in out for e in "📡📁🔌⚠")


def test_main_bind_address_selection(tmp_path, run_main, monkeypatch):
    # Interface missing: all interfaces, with a warning
    out, server = run_main("-d", str(tmp_path))
    assert server.addr[0] == "0.0.0.0"
    assert "Bind: 0.0.0.0 (all interfaces)" in out and "Interface tun0 not found" in out
    # Interface present: bind only to it
    monkeypatch.setattr(ls, "_get_ip_by_iface_linux", lambda i: "10.10.14.2" if i == "tun9" else "")
    out, server = run_main("-d", str(tmp_path), "--iface", "tun9")
    assert server.addr[0] == "10.10.14.2"
    assert "Bind: 10.10.14.2 (tun9)" in out and "http://10.10.14.2:" in out and "not found" not in out
    # Explicit -H wins and is reported as given
    out, server = run_main("-d", str(tmp_path), "--iface", "tun9", "-H", "192.0.2.7")
    assert server.addr[0] == "192.0.2.7"
    assert "Bind: 192.0.2.7\n" in out and "not found" not in out
    out, server = run_main("-d", str(tmp_path), "-H", "0.0.0.0")
    assert server.addr[0] == "0.0.0.0" and "Bind: 0.0.0.0 (all interfaces)" in out and "not found" not in out


def test_main_uploads_and_logs(tmp_path, run_main):
    updir = tmp_path / "loot"
    out, _ = run_main(
        "-d", str(tmp_path), "--upload", "--upload-dir", str(updir), "--max-upload-mb", "1", "-v",
        "--logfile", str(tmp_path / "a.log"), "-p", "0",
    )  # fmt: skip
    assert f"Uploads: ENABLED → {os.path.realpath(updir)} · limit: 1 MB · existing files are kept" in out
    assert f"Access log: ON (stdout and {tmp_path / 'a.log'})" in out
    assert "inside the served directory" in out  # the log file lives in the served dir here
    assert "Uploads land in the served directory" not in out
    assert not updir.exists()  # created on first upload only

    out, _ = run_main("-d", str(tmp_path), "--upload", "--max-upload-mb", "0", "--overwrite", "-v")
    assert "no size limit · existing files are overwritten" in out and "Access log: ON (stdout)" in out

    out, _ = run_main("-d", str(tmp_path), "--upload", "--upload-dir", str(tmp_path))
    assert "Uploads land in the served directory" in out and f"limit: {ls.DEFAULT_MAX_UPLOAD_MB} MB" in out


def test_main_relative_paths_resolve_from_launch_dir(tmp_path, run_main, monkeypatch):
    served = tmp_path / "served"
    work = tmp_path / "work"
    served.mkdir()
    work.mkdir()
    (served / "a.txt").write_text("x")
    monkeypatch.chdir(work)
    out, server = run_main("-d", str(served), "--logfile", "acc.log", "--upload", "-v")
    assert f"Access log: ON (stdout and {work / 'acc.log'})" in out and "inside the served directory" not in out
    assert "201" in put(server.handler, "/loot.bin", b"x")[0]
    assert "200" in run_raw(server.handler, http_request("GET", "/a.txt"))[0]
    assert (work / "uploads" / "loot.bin").exists() and (work / "acc.log").exists()
    assert sorted(p.name for p in served.iterdir()) == ["a.txt"]
    assert os.getcwd() == str(work)


def test_main_hides_upload_dir_from_recursive_listing(tmp_path, run_main, monkeypatch):
    (tmp_path / "uploads").mkdir()
    (tmp_path / "uploads" / "loot.txt").write_text("secret")
    (tmp_path / "tool.sh").write_text("x")
    monkeypatch.chdir(tmp_path)
    out, _ = run_main("-r", "--upload")
    assert "tool.sh" in out and "loot.txt" not in out
    out, _ = run_main("-r")
    assert "loot.txt" in out


def test_main_logfile_only(tmp_path, run_main):
    served = tmp_path / "served"
    served.mkdir()
    out, _ = run_main("-d", str(served), "--logfile", str(tmp_path / "acc.log"), "-p", "0")
    assert "Access log →" in out and "inside the served directory" not in out


def test_main_invalid_dir(tmp_path, run_main):
    with pytest.raises(SystemExit) as ex:
        run_main("-d", str(tmp_path / "does_not_exist"))
    assert ex.value.code == 1


def test_main_server_start_failure(tmp_path, monkeypatch, capsys):
    def boom(addr, handler):
        raise OSError(errno.EADDRNOTAVAIL, "bad address")

    monkeypatch.setattr(ls, "ReusableThreadingHTTPServer", boom)
    monkeypatch.setattr(sys, "argv", ["lootserve.py", "-d", str(tmp_path), "-H", "203.0.113.1"])
    with pytest.raises(SystemExit) as ex:
        ls.main()
    assert ex.value.code == 2 and "Error starting server" in capsys.readouterr().err


def test_main_survives_console_without_unicode(tmp_path, monkeypatch):
    (tmp_path / "a.txt").write_text("x")
    FakeServer.instances = []
    monkeypatch.setattr(ls, "ReusableThreadingHTTPServer", FakeServer)
    monkeypatch.setattr(ls, "_get_ip_by_iface_linux", lambda i: "")
    raw = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw, encoding="ascii"))
    monkeypatch.setattr(sys, "argv", ["lootserve.py", "-d", str(tmp_path), "-H", "127.0.0.1", "--upload"])
    ls.main()
    sys.stdout.flush()
    assert b"Uploads: ENABLED" in raw.getvalue()


def test_version_and_module_meta(monkeypatch, capsys):
    assert ls.__version__ == "0.2.0"
    monkeypatch.setattr(sys, "argv", ["lootserve.py", "-V"])
    with pytest.raises(SystemExit) as ex:
        ls.main()
    assert ex.value.code == 0 and ls.__version__ in capsys.readouterr().out
