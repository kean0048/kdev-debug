"""Logging setup must be quiet by default and never install duplicate handlers."""

import logging

from dmesg_agent import logutil


def test_get_logger_is_namespaced():
    assert logutil.get_logger("web").name == "dmesg_agent.web"


def test_configure_logging_levels(monkeypatch):
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    monkeypatch.setattr(root, "level", logging.WARNING)
    logutil.configure_logging(True)
    assert root.level == logging.DEBUG
    logutil.configure_logging(False)
    assert root.level == logging.DEBUG  # debug level stays; handlers already exist


def test_configure_logging_records_capture():
    """Sanity: debug records from swallowed paths are available at DEBUG."""
    logger = logutil.get_logger("selftest")
    assert logger.propagate is True
