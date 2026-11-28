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
