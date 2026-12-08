"""Issue bundle: a directory holding every artifact of one problem report.

The real unit of analysis for a filed issue is not one dmesg file — it is the
whole bundle: the boot log, the log from a failing resume, a couple of sosreports
taken on different kernel/driver versions, the reporter's description. Sutton-bot
style root-causing comes from *comparing* those artifacts. This loader turns a
directory into:

  - one main kernel log for triage (the largest log member);
  - every other member attached to the evidence corpus with a provenance tag
    (its file name plus the kernel / NVIDIA driver / BIOS version detected
    inside it, so a quote can be attributed to a specific version);
  - the reporter's description / comments as untrusted issue text — never
    evidence.

Members are read fully into memory. Binary and oversized files are skipped and
reported, never guessed at.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

from ..errors import CollectError
from .base import RawBundle
from .filelog import derive_hostname
from .packages import EXTRA_CHAR_BUDGET, _trim, load_offline_input

# reporter documentation inside the bundle — context, never evidence
ISSUE_FILES = {"issue.json", "description.txt", "comments.txt"}
# files that are not text logs: attached for the human, excluded from the corpus
BINARY_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".zip", ".7z",
                   ".bin", ".dmp", ".iso", ".mp4", ".mov", ".crash", ".vmcore"}

_MEMBER_CAP = 300_000          # per non-main member joined to the corpus
# Every member is read fully into memory and only its head/tail ever reaches the
# corpus, so a huge file is pure waste — and a bundle is an *untrusted* directory:
# one planted 500 MB file would exhaust memory before triage could reject it.
_MEMBER_FILE_CAP = 64 * 1024 * 1024
_LINUX_VER_RE = re.compile(r"Linux version (\S+)")
# NVIDIA driver versions look like 595.99.02 / 535.129.03 (major is 3-4 digits),
# which keeps the "x86_64" in "NVIDIA UNIX ... for x86_64" from being captured
_NVIDIA_VER_RE = re.compile(r"NVIDIA UNIX.*?(\d{3,4}\.\d{1,2}\.\d{1,2})")
_BIOS_VER_RE = re.compile(r"(?i)bios\s+(?:revision|version)[:\s]+([A-Za-z0-9._-]+)")


@dataclass
class BundleMember:
    path: str
    name: str
    kernel_version: str
    nvidia_driver: str
    bios: str
    lines: int
    is_main: bool = False

    def label(self) -> str:
        bits = [self.name]
        if self.kernel_version:
            bits.append(f"kernel {self.kernel_version}")
        if self.nvidia_driver:
            bits.append(f"nvidia {self.nvidia_driver}")
        if self.bios:
            bits.append(f"bios {self.bios}")
        return " | ".join(bits)

    def as_dict(self) -> dict:
        return {"file": self.name, "kernel_version": self.kernel_version,
                "nvidia_driver": self.nvidia_driver, "bios": self.bios,
                "lines": self.lines, "main": self.is_main}


@dataclass
class IssueBundle:
    bundle: RawBundle
    members: list[BundleMember] = field(default_factory=list)
    extra_sources: list[tuple[str, str]] = field(default_factory=list)
    issue_text: str = ""
    skipped: list[str] = field(default_factory=list)


def _detect_versions(text: str, fallback_kernel: str) -> tuple[str, str, str]:
    head = "\n".join(text.splitlines()[:200])
    m = _LINUX_VER_RE.search(head) or _LINUX_VER_RE.search(text)
    kernel = m.group(1) if m else fallback_kernel
    m = _NVIDIA_VER_RE.search(text)
    driver = m.group(1) if m else ""
    m = _BIOS_VER_RE.search(text)
    bios = m.group(1) if m else ""
    return kernel, driver, bios


def _issue_doc_text(path: str) -> str:
    """Render one reporter document; issue.json is pulled apart, the rest is verbatim."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except OSError:
        return ""
    name = os.path.basename(path)
    if name == "issue.json":
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            return f"## {name}\n{_trim(raw, 6_000)}"
        fields = obj.get("fields", obj)
        parts: list[str] = []
        for key, header in (("summary", "Summary"), ("description", "Description"),
                            ("status", "Status"), ("priority", "Priority")):
            value = fields.get(key)
            if isinstance(value, dict):
                value = value.get("name") or value.get("value")
            if value:
                parts.append(f"**{header}:** {_trim(str(value), 6_000)}")
        return f"## {name}\n" + "\n\n".join(parts) if parts else ""
    return f"## {name}\n{_trim(raw, 6_000)}" if raw.strip() else ""


def _iter_candidates(root: str) -> tuple[list[str], list[str]]:
    logs: list[str] = []
    skipped: list[str] = []
    for dirpath, _dirs, files in os.walk(root):
        for fname in sorted(files):
            path = os.path.join(dirpath, fname)
            # a bundle directory is untrusted input: a symlink would let it pull
            # an arbitrary file of the host (a key, a shadow file) into the
            # corpus and out to the LLM endpoint
            if os.path.islink(path):
                skipped.append(f"{fname}: symlink, not followed")
                continue
            ext = os.path.splitext(fname)[1].lower()
            if ext in BINARY_SUFFIXES:
                skipped.append(f"{fname}: binary attachment, not a text log")
                continue
            try:
                size = os.path.getsize(path)
            except OSError as e:
                skipped.append(f"{fname}: {e}")
                continue
            if size > _MEMBER_FILE_CAP:
                skipped.append(f"{fname}: over {_MEMBER_FILE_CAP // (1024 * 1024)} MB, skipped")
                continue
            logs.append(path)
    return sorted(logs), skipped


def load_bundle(root: str, kernel: str = "unknown",
                distro: str = "unknown") -> IssueBundle:
    """Import a bundle directory. Raises CollectError when nothing is usable."""
    if not os.path.isdir(root):
        raise CollectError(f"--bundle needs a directory, {root!r} is not one")
    candidates, skipped = _iter_candidates(root)
    if not candidates:
        raise CollectError(f"bundle {root}: no readable text artifacts found")

    issue_docs: list[str] = []
    for path in candidates:
        if os.path.basename(path).lower() in ISSUE_FILES:
            text = _issue_doc_text(path)
            if text:
                issue_docs.append(text)

    loaded: list[tuple[BundleMember, str, list[tuple[str, str]]]] = []
    for path in candidates:
        name = os.path.basename(path)
        if name.lower() in ISSUE_FILES:
            continue
        try:
            pkg = load_offline_input(path, kernel=kernel, distro=distro)
        except CollectError as e:
            skipped.append(f"{name}: {e}")
            continue
        text = pkg.bundle.dmesg_text
        if not text.strip():
            skipped.append(f"{name}: empty after parsing")
            continue
        kv, driver, bios = _detect_versions(text, pkg.bundle.kernel_version)
        loaded.append((BundleMember(path=path, name=name, kernel_version=kv,
                                    nvidia_driver=driver, bios=bios,
                                    lines=text.count("\n") + 1), text,
                       pkg.extra_sources))
    if not loaded:
        raise CollectError(f"bundle {root}: no member could be parsed as a kernel log"
                           + (f" (skipped: {'; '.join(skipped[:5])})" if skipped else ""))

    main_idx = max(range(len(loaded)), key=lambda i: loaded[i][0].lines)
    main_member, main_text, _main_extras = loaded[main_idx]
    main_member.is_main = True

    host = derive_hostname(main_text)
    if not host:
        # the main log is often raw dmesg (no hostname); a journalctl-style or
        # sosreport member usually carries one, and the case library needs a
        # stable host identity or recurrence can never accumulate
        for _m, other_text, _s in loaded:
            host = derive_hostname(other_text)
            if host:
                break
    extra: dict = {"note": "issue bundle: one directory, several artifacts; "
                           "only the main log feeds triage, the rest is corpus",
                   "bundle_members": [m.as_dict() for m, _t, _s in loaded]}
    if host:
        extra["hostname"] = host
    bundle = RawBundle(
        dmesg_text=main_text,
        kernel_version=main_member.kernel_version,
        distro=distro,
        extra_context=extra,
        source=(f"bundle:{root} (main={main_member.name}, "
                f"{len(loaded)} log artifact(s)"
                f"{', ' + str(len(issue_docs)) + ' reporter doc(s)' if issue_docs else ''})"),
    )

    extra_sources: list[tuple[str, str]] = []
    used = 0

    def _join(label: str, body: str, member: BundleMember | None = None) -> bool:
        nonlocal used
        if used + len(body) > EXTRA_CHAR_BUDGET:
            if member is not None:
                skipped.append(f"{member.name}: bundle budget reached, "
                               f"not joined to the corpus")
            return False
        extra_sources.append((label, body))
        used += len(body)
        return True

    for i, (m, text, sub_sources) in enumerate(loaded):
        if i != main_idx:
            _join(m.label(), _trim(text, _MEMBER_CAP), m)
        # keep a member's own attached evidence (e.g. smartctl inside a sosreport)
        for sub_label, sub_text in sub_sources:
            _join(f"{m.name}: {sub_label}", sub_text)

    issue_text = "\n\n".join(issue_docs)
    return IssueBundle(bundle=bundle, members=[m for m, _t, _s in loaded],
                       extra_sources=extra_sources, issue_text=issue_text,
                       skipped=skipped)


def render_bundle_provenance(bundle: RawBundle) -> str:
    """Compact member table for the prompt (the version context the analysis needs)."""
    members = bundle.extra_context.get("bundle_members") or []
    if not members:
        return ""
    lines = ["| file | kernel | nvidia driver | bios | lines | main |", "|---|---|---|---|---|---|"]
    for m in members:
        lines.append(f"| {m['file']} | {m['kernel_version'] or '?'} | "
                     f"{m['nvidia_driver'] or '-'} | {m['bios'] or '-'} | "
                     f"{m['lines']} | {'yes' if m['main'] else ''} |")
    return "\n".join(lines)
