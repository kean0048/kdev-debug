"""Web job manager and HTTP failure paths not covered by the happy-path test."""

import json
import subprocess
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from dmesg_agent.plugins.web import server


def _manager(tmp_path, runner=None):
    return server.JobManager(tmp_path / "jobs", runner=runner)


def test_restart_restores_done_and_failed_jobs(tmp_path):
    root = tmp_path / "jobs"
    manager = server.JobManager(root)
    done = manager.create("dmesg.txt", host_id="h1")
    (done.dir / "report.md").write_text("# report\n", encoding="utf-8")
    failed = manager.create("other.txt", host_id="h2")
    (root / "not-a-job").mkdir()
    (root / "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").mkdir()  # no meta.json

    restarted = server.JobManager(root)
    assert restarted.get(done.id).status == "done"
    assert restarted.get(failed.id).status == "failed"
    assert "stopped before" in restarted.get(failed.id).error
    assert len(restarted.jobs) == 2
    assert [j["id"] for j in restarted.list()]


def test_broken_meta_json_is_ignored(tmp_path):
    root = tmp_path / "jobs"
    root.mkdir()
    bad = root / ("a" * 32)
    bad.mkdir()
    (bad / "meta.json").write_text("{not json", encoding="utf-8")
    manager = server.JobManager(root)
    assert manager.jobs == {}


def test_upload_validation(tmp_path, monkeypatch):
    manager = _manager(tmp_path)
    job = manager.create("dmesg.txt")
    with pytest.raises(KeyError):
        manager.upload_target("0" * 32)
    with pytest.raises(ValueError):
        manager.save_upload(job.id, b"")
    monkeypatch.setattr(server, "MAX_UPLOAD", 4)
    with pytest.raises(ValueError):
        manager.save_upload(job.id, b"12345")
    manager.save_upload(job.id, b"1234")
    assert job.status == "uploaded"
    job.status = "running"
    with pytest.raises(ValueError):
        manager.upload_target(job.id)  # a running job no longer accepts uploads


def test_finish_upload_without_part_file(tmp_path):
    manager = _manager(tmp_path)
    job = manager.create("dmesg.txt")
    with pytest.raises(ValueError):
        manager.finish_upload(job)


def test_job_to_dict_includes_log_and_stage(tmp_path):
    manager = _manager(tmp_path)
    job = manager.create("dmesg.txt")
    job.log_path = job.dir / "run.log"
    job.log_path.write_text("[1/5] collect\n[5/5] verify evidence\n", encoding="utf-8")
    data = job.to_dict(include_log=True)
    assert data["stage"] == "[5/5] verify evidence"
    assert "[1/5] collect" in data["log"]


class _Proc:
    def __init__(self, waits, lookup=False):
        self.waits = list(waits)
        self.lookup = lookup
        self.signals = []
        self.terminated = False
        self.killed = False

    def send_signal(self, sig):
        if self.lookup:
            raise ProcessLookupError
        self.signals.append(sig)

    def wait(self, timeout=None):
        action = self.waits.pop(0) if self.waits else "ok"
        if action == "timeout":
            raise subprocess.TimeoutExpired("cmd", timeout)
        return 0

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True


def test_cancel_paths(tmp_path):
    manager = _manager(tmp_path)
    with pytest.raises(KeyError):
        manager.cancel("0" * 32)

    done = manager.create("done.txt")
    done.status = "done"
    assert manager.cancel(done.id) is done  # already finished: no-op

    created = manager.create("created.txt")
    assert manager.cancel(created.id).status == "cancelled"

    running = manager.create("running.txt")
    running.status = "running"
    running.proc = _Proc([], lookup=True)
    manager.cancel(running.id)
    assert running.cancel_requested and running.status == "running"

    slow = manager.create("slow.txt")
    slow.status = "running"
    slow.proc = _Proc(["timeout", "timeout"])
    manager.cancel(slow.id)
    assert slow.proc.terminated and slow.proc.killed


def _server(tmp_path, token=None):
    manager = _manager(tmp_path)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(manager, token))
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, manager, f"http://127.0.0.1:{httpd.server_address[1]}"


def _request(url, data=None, method="POST", headers=None, timeout=3):
    req = urllib.request.Request(url, data=data, method=method,
                                 headers=headers or {})
    return urllib.request.urlopen(req, timeout=timeout)


def _http_error(fn):
    try:
        fn()
    except urllib.error.HTTPError as e:
        return e.code
    raise AssertionError("expected HTTPError")


def test_http_error_paths(tmp_path, monkeypatch):
    httpd, _manager_, base = _server(tmp_path, token="t")
    try:
        assert _http_error(lambda: _request(
            base + "/api/jobs/not-a-job?token=t", method="PUT")) == 404
        assert _http_error(lambda: _request(
            base + "/api/jobs/" + "a" * 32 + "/file?token=t", method="PUT")) == 411
        assert _http_error(lambda: _request(
            base + "/api/jobs/not-a-route?token=t", data=b"{}")) == 404
        assert _http_error(lambda: _request(
            base + "/api/jobs?token=t", data=b"{not json",
            headers={"Content-Type": "application/json"})) == 400
        assert _http_error(lambda: _request(
            base + "/api/jobs/" + "b" * 32 + "/start?token=t", data=b"{}")) == 404
        assert _http_error(lambda: _request(
            base.replace("127.0.0.1", "127.0.0.1") + "/no-such-path?token=t",
            method="GET")) == 404

        # upload too large (limit patched for the test)
        job = json.load(_request(
            base + "/api/jobs?token=t", data=json.dumps({"filename": "x"}).encode(),
            headers={"Content-Type": "application/json"}))["id"]
        monkeypatch.setattr(server, "MAX_UPLOAD", 4)
        assert _http_error(lambda: _request(
            base + f"/api/jobs/{job}/file?token=t", data=b"12345", method="PUT",
            headers={"Content-Type": "application/octet-stream"})) == 413
    finally:
        httpd.shutdown()


def test_http_cancel_endpoint(tmp_path):
    httpd, _manager_, base = _server(tmp_path, token="t")
    try:
        job = json.load(_request(
            base + "/api/jobs?token=t", data=b"{}",
            headers={"Content-Type": "application/json"}))["id"]
        body = json.load(_request(
            base + f"/api/jobs/{job}/cancel?token=t", data=b"{}"))
        assert body["status"] == "cancelled"
    finally:
        httpd.shutdown()


def test_serve_port_in_use(tmp_path):
    import socket
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    try:
        assert server.serve("127.0.0.1", port, None, str(tmp_path), False) == 2
    finally:
        sock.close()


def test_serve_shuts_down_on_interrupt(tmp_path, monkeypatch, capsys):
    class FakeHTTPD:
        server_address = ("127.0.0.1", 43210)
        daemon_threads = False

        def serve_forever(self):
            raise KeyboardInterrupt

        def server_close(self):
            self.closed = True

    fake = FakeHTTPD()
    monkeypatch.setattr(server, "ThreadingHTTPServer", lambda addr, handler: fake)
    monkeypatch.setattr("webbrowser.open", lambda url: (_ for _ in ()).throw(OSError))
    assert server.serve("127.0.0.1", 0, None, str(tmp_path), True) == 0
    assert fake.closed is True
    assert "web server stopped" in capsys.readouterr().err
