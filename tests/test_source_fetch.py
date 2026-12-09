import gzip

from dmesg_agent import source_fetch


class _Resp:
    def __init__(self, body: bytes):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, n=-1):
        return self.body


def test_fetch_source_bugzilla(monkeypatch):
    monkeypatch.setattr(source_fetch, "_get_json",
                        lambda *args, **kwargs: {
                            "bugs": {"7": {"comments": [{"text": "hello"}]}}})
    row = {"source": "bugzilla:bugzilla.kernel.org", "source_id": "7",
           "title": "t", "urls": []}
    assert source_fetch.fetch_source(row) == ("t", "hello")


def test_fetch_source_launchpad(monkeypatch):
    monkeypatch.setattr(source_fetch, "_get_json",
                        lambda *args, **kwargs: {"title": "lt",
                                                 "description": "ld"})
    row = {"source": "launchpad", "source_id": "42", "title": "t", "urls": []}
    assert source_fetch.fetch_source(row) == ("lt", "ld")


def test_fetch_source_lore_thread(monkeypatch):
    mbox = (
        "From a@example.com Mon Nov 25 10:00:00 2026\n"
        "Message-ID: <m@x>\n"
        "Date: Mon, 25 Nov 2026 10:00:00 +0000\n"
        "Subject: nvme timeout report\n\n"
        "[ 1.0] nvme nvme0: I/O 12 timeout\n\n").encode()
    body = gzip.compress(mbox)
    monkeypatch.setattr(source_fetch.urllib.request, "urlopen",
                        lambda req, timeout=None: _Resp(body))
    row = {"source": "lore", "source_id": "m@x", "title": "fallback",
           "urls": ["https://lore.kernel.org/all/m@x/"]}
    title, text = source_fetch.fetch_source(row)
    assert title == "nvme timeout report"
    assert "I/O 12 timeout" in text


def test_unknown_or_failing_source_returns_none(monkeypatch):
    assert source_fetch.fetch_source({"source": "unknown", "source_id": "1"}) is None

    def boom(*a, **kw):
        raise OSError("network down")
    monkeypatch.setattr(source_fetch, "_get_json", boom)
    assert source_fetch.fetch_source(
        {"source": "bugzilla:x", "source_id": "1", "title": "t"}) is None


def test_lore_requires_a_message_id():
    assert source_fetch.fetch_source({"source": "lore", "source_id": ""}) is None


def test_lore_oversized_download_is_skipped(monkeypatch):
    monkeypatch.setattr(source_fetch, "MAX_BYTES", 4)
    monkeypatch.setattr(source_fetch.urllib.request, "urlopen",
                        lambda req, timeout=None: _Resp(b"123456789"))
    assert source_fetch.fetch_source(
        {"source": "lore", "source_id": "m@x", "title": "t"}) is None


def test_fetch_lore_rejects_gzip_bomb(monkeypatch):
    # A tiny download that expands past the cap must be refused, not buffered
    monkeypatch.setattr(source_fetch, "MAX_BYTES", 1024)
    bomb = gzip.compress(b"A" * 8192)
    monkeypatch.setattr(source_fetch.urllib.request, "urlopen",
                        lambda req, timeout=None: _Resp(bomb))
    row = {"source": "lore", "source_id": "m@x", "title": "t", "urls": []}
    assert source_fetch.fetch_source(row) is None


def test_malformed_headers_and_bodies_are_tolerated(monkeypatch):
    def broken(value):
        raise ValueError("bad header")
    monkeypatch.setattr(source_fetch, "make_header", broken)
    assert source_fetch._decode_subject("=?utf-8?b?bad?=") == "=?utf-8?b?bad?="

    class BadMessage:
        def is_multipart(self):
            return True

        def walk(self):
            raise ValueError("bad mime")
    assert source_fetch._message_body(BadMessage()) == ""


def test_message_body_multipart():
    class Part:
        def get_content_type(self):
            return "text/plain"

        def get_payload(self, decode=False):
            return b"hello"

    class Message:
        def is_multipart(self):
            return True

        def walk(self):
            return [Part(), Part()]
    assert source_fetch._message_body(Message()) == "hello\nhello"
