"""Prefilter: cut suspicious segments out of the whole log using known error signatures,
reducing noise and token usage."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime

try:
    from . import _fast as _fast_mod
except Exception:  # extension not built: pure-Python path still works
    _fast_mod = None

CONTEXT = 3  # lines of context kept around each hit


@dataclass
class Block:
    start: int  # 1-based, inclusive
    end: int    # 1-based, inclusive
    names: list[str] = field(default_factory=list)


SIGNATURES: list[tuple[str, re.Pattern]] = [
    (name, re.compile(pattern, re.IGNORECASE))
    for name, pattern in [
        ("panic", r"kernel panic|Attempted to kill"),
        ("bug", r"\bBUG[:\s]|\bOops\b"),
        ("call-trace", r"Call Trace|stack backtrace"),
        ("fault", r"general protection fault|\bKASAN\b|\bKCSAN\b|null pointer dereference|page fault"),
        ("lockup", r"soft lockup|hard LOCKUP|hard lockup|watchdog.*BUG"),
        ("hung-task", r"blocked for more than|hung_task|\btainted\b"),
        # require the actual kernel OOM-killer wording: bare "Out of memory"
        # also appears in driver errors (e.g. NVRM's NV_ERR_NO_MEMORY)
        ("oom", r"Out of memory: Killed process|oom-kill|oom_reaper|Memory cgroup out of memory"),
        ("segfault", r"segfault|\btraps:|\bDo \w+ fault\b"),
        ("fs-error", r"EXT4-fs error|EXT4-fs warning|XFS \(.*\): .*(error|corruption)|BTRFS.*error|"
                     r"(?:exFAT|vfat|ntfs|f2fs)[- ]?fs.*(?:not properly unmounted|corrupt|error)|"
                     r"Volume was not properly unmounted|Please run fsck"),
        ("io-error", r"I/O error|blk_update_request|critical target|medium error|critical write"),
        ("nvme", r"nvme[0-9]*.*(error|timeout|reset|abort|failing)"),
        ("ata", r"ata[0-9]+.*(error|exception|hardreset|failed|EMERG)"),
        ("mce", r"\bmce\b|Machine check|Hardware Error|Uncorrectable"),
        ("edac", r"EDAC.*(error|corrected)"),
        # "AER" alone also appears in capability listings and "AER: enabled with
        # IRQ n" on every healthy boot; require an actual error report
        ("pcie-aer", r"AER:\s*(?:Corrected|Uncorrected|Fatal|Non-?Fatal)|PCIe Bus Error|"
                     r"pcieport.*error|\bAER\b.*(?:error|fail)"),
        # "thermal" alone matches governor registration, thermal_zone registration
        # and "Thermal monitoring enabled" on every healthy boot
        ("thermal", r"temperature (?:above|exceed|critical)|"
                    r"\bthermal\b.*(?:throttl|critical|shutdown|shutting down|trip|exceed|"
                    r"alert|failed|error|warning)|throttl|over-?heat"),
        # word boundaries: "hang" must not match inside "changed"
        ("gpu-amd", r"amdgpu.*\b(?:reset\w*|hang(?:s|ing)?|ih error|halt\w*|timeouts?)\b|"
                    r"ring .*timeout|\[drm\].*timeout"),
        ("gpu-nvidia", r"\bXid\b|\bNVRM\b|nvidia.*(error|fault|bug)"),
        ("gpu-nouveau", r"nouveau.*(error|fault|gr \d)"),
        ("gpu-intel", r"i915.*\b(?:errors?|fail(?:ed|ure|s)?|hang(?:s|ing)?|reset\w*|timeouts?|bugs?)\b"),
        ("usb", r"usb .*(disconnect|reset|error)|xhci.*(died|error|timeout)|hub .*(disconnect|error)"),
        ("net-link", r"link is (down|up)|NIC Link is (Down|Up)"),
        ("nfs", r"nfs: server \S+ (?:not responding|timed out)|"
                r"NFS: server \S+ not responding"),
        ("net-ddos", r"possible SYN flooding|TCP: request_sock"),
        ("security", r"audit:.*denied|apparmor.*DENIED|avc:\s*denied"),
        ("firmware", r"(Direct-)?[Ff]irmware load.*(?:fail|error)|failed to load|"
                     r"no suitable firmware found|Failed to open topology file"),
        ("driver", r"driver .*(?:failed|error)|(?:probe|init).*(?:failed|error)|"
                   r"[Tt]imeout reading .*register|Bluetooth:.*(?:fail|error)|"
                   r"unrecognized JEDEC id"),
        ("power", r"(suspend|resume|hibernate).*fail|ACPI.*error"),
        # additional signatures in the style of syzkaller pkg/report
        ("lockdep", r"circular locking|deadlock|inconsistent lock state|already held|trying to lock"),
        ("rcu-stall", r"rcu.*stall|self-detected stall"),
        ("sanitizer", r"\bUBSAN\b|\bKFENCE\b|use-after-free|slab.*corrupt|list.*corrupted|refcount_t:|BUG: (MAX_|Kmap)"),
        ("page-alloc", r"page allocation failure|pageblock|corrupted page|bad page"),
        ("workqueue", r"BUG: workqueue|workqueue.*lockup|workqueue: *WARNING"),
        ("warning", r"WARNING:"),
        # non-kernel signals: appear in journals that mix kernel + userspace lines
        ("systemd-failed", r"Main process exited|Failed to start|entered failed state|failed with result"),
        ("app-crash", r"core dumped|Aborted|Assertion .* failed|double free|corrupted"),
        ("disk-space", r"No space left on device|ENOSPC|write failed.*space"),
    ]
]

GENERIC_LEVEL = re.compile(r"\b(err|error|fail|failed|failure|fault|crit|alert|emerg|panic)\b", re.IGNORECASE)

# Lines that carry a signature's wording but are known-benign boot chatter.
# A false-positive segment is not free: every selected signature becomes a
# signal the analysis is *required* to address, so benign chatter forces the
# model to invent a finding or a dismissal for it.
SUPPRESS: dict[str, re.Pattern] = {
    "warning": re.compile(r"i8042: Warning: Keylock active", re.IGNORECASE),
    # journald's standard "journal file was not closed cleanly" recovery line
    # contains the word "corrupted" but is not an application crash; treating
    # it as one forced a false triage signal and a guaranteed retry.
    "app-crash": re.compile(r"systemd-journald.*\.journal corrupted or uncleanly shut down",
                            re.IGNORECASE),
}


# Required substrings per signature: ANY match of a signature's regex must
# contain at least one of these (lowercase, case-insensitive). This is a
# conservative superset gate — it can admit lines that then fail the regex,
# but it must never reject a line the regex would match. When the C extension
# is present the scan runs there (one pass over all literals); otherwise the
# same check runs in Python. tests/test_fast.py asserts, for every fixture
# log, that gated match_names() equals ungated match_names().
_SIG_LITERALS: dict[str, tuple[str, ...]] = {
    "panic": ("kernel panic", "attempted to kill"),
    "bug": ("bug", "oops"),
    "call-trace": ("call trace", "stack backtrace"),
    "fault": ("general protection fault", "kasan", "kcsan",
              "null pointer dereference", "page fault"),
    "lockup": ("lockup", "watchdog"),
    "hung-task": ("blocked for more than", "hung_task", "tainted"),
    "oom": ("out of memory: killed process", "oom-kill", "oom_reaper",
            "memory cgroup out of memory"),
    "segfault": ("segfault", "traps:", "fault"),
    "fs-error": ("ext4-fs", "xfs (", "btrfs", "exfat", "vfat", "ntfs", "f2fs",
                 "volume was not properly unmounted", "please run fsck"),
    "io-error": ("i/o error", "blk_update_request", "critical target",
                 "medium error", "critical write"),
    "nvme": ("nvme",),
    "ata": ("ata",),
    "mce": ("mce", "machine check", "hardware error", "uncorrectable"),
    "edac": ("edac",),
    "pcie-aer": ("aer", "pcie bus error", "pcieport"),
    "thermal": ("temperature", "thermal", "throttl", "heat"),
    "gpu-amd": ("amdgpu", "ring ", "[drm]"),
    "gpu-nvidia": ("xid", "nvrm", "nvidia"),
    "gpu-nouveau": ("nouveau",),
    "gpu-intel": ("i915",),
    "usb": ("usb ", "xhci", "hub "),
    "net-link": ("link is ",),
    "nfs": ("nfs: server ",),
    "net-ddos": ("possible syn flooding", "tcp: request_sock"),
    "security": ("audit:", "apparmor", "avc:"),
    "firmware": ("firmware load", "failed to load", "no suitable firmware found",
                 "failed to open topology file"),
    "driver": ("driver ", "probe", "init", "timeout reading ", "bluetooth:",
               "jedec"),
    "power": ("suspend", "resume", "hibernate", "acpi"),
    "lockdep": ("circular locking", "deadlock", "inconsistent lock state",
                "already held", "trying to lock"),
    "rcu-stall": ("rcu", "stall"),
    "sanitizer": ("ubsan", "kfence", "use-after-free", "slab", "list",
                  "corrupt", "refcount_t:", "bug: max_", "bug: kmap"),
    "page-alloc": ("page allocation failure", "pageblock", "corrupted page",
                   "bad page"),
    "workqueue": ("workqueue",),
    "warning": ("warning:",),
    "systemd-failed": ("main process exited", "failed to start",
                       "entered failed state", "failed with result"),
    "app-crash": ("core dumped", "aborted", "assertion", "double free",
                  "corrupted"),
    "disk-space": ("no space left on device", "enospc", "write failed"),
}
# GENERIC_LEVEL word screen: every word-boundary match contains one of these.
_GENERIC_LITERALS: tuple[str, ...] = (
    "err", "fail", "fault", "crit", "alert", "emerg", "panic")

_SIG_INDEX = {name: i for i, (name, _) in enumerate(SIGNATURES)}
_MISSING_LITERALS = sorted(set(_SIG_INDEX) - set(_SIG_LITERALS))
if _MISSING_LITERALS:
    raise RuntimeError(
        "SIGNATURES entries without _SIG_LITERALS annotations: "
        + ", ".join(_MISSING_LITERALS))
_ALL_SIGS: list[int] = list(range(len(SIGNATURES)))
_PREFILTER: list[tuple[int, tuple[str, ...]]] = [
    (idx, _SIG_LITERALS[name]) for name, idx in _SIG_INDEX.items()
    if name in _SIG_LITERALS
]
if _fast_mod is not None:
    _fast_mod.triage_prepare(_PREFILTER, _GENERIC_LITERALS)


def _candidates_py(line: str) -> list[int]:
    """Python-side superset prefilter (same contract as the C scan)."""
    if not line.isascii():
        return _ALL_SIGS
    low = line.lower()
    return [idx for idx, lits in _PREFILTER if any(lit in low for lit in lits)]


def _match_names_ungated(line: str) -> list[str]:
    """Full 36-regex pass: the reference the prefilter must never contradict."""
    return [name for name, pat in SIGNATURES
            if pat.search(line)
            and not (name in SUPPRESS and SUPPRESS[name].search(line))]


def match_names(line: str) -> list[str]:
    """Signature names this line triggers, after known-benign suppression.

    Every consumer of the signatures (block selection, the cycle table, the
    cross-version matrix) must go through here, or a suppressed line would
    count as a fault in one table and not in another.
    """
    if _fast_mod is not None:
        scan = _fast_mod.triage_scan(line)
        cands: list[int] | tuple[int, ...] = _ALL_SIGS if scan is None else scan[0]
    else:
        cands = _candidates_py(line)
    names: list[str] = []
    for idx in cands:
        name, pat = SIGNATURES[idx]
        if pat.search(line) and not (name in SUPPRESS and SUPPRESS[name].search(line)):
            names.append(name)
    return names


def _generic_hit(line: str) -> bool:
    """GENERIC_LEVEL screen with the same literal prefilter contract."""
    if _fast_mod is not None:
        scan = _fast_mod.triage_scan(line)
        if scan is not None and not scan[1]:
            return False
    elif line.isascii() and not any(lit in line.lower() for lit in _GENERIC_LITERALS):
        return False
    return bool(GENERIC_LEVEL.search(line))

# Signals the analysis must address once triage selects them: name -> keywords
# that show the model dealt with the signal somewhere (a finding, an
# inconclusive concern, or a dismissal with a verbatim counter-quote).
COVERAGE_SIGNALS: dict[str, tuple[str, ...]] = {
    "panic": ("panic",),
    "bug": ("oops", "bug"),
    "fault": ("kasan", "kcsan", "null pointer", "protection fault",
              "page fault", "use-after-free"),
    "lockup": ("lockup", "lock up", "watchdog"),
    "hung-task": ("hung task", "hung_task", "blocked for more than"),
    "oom": ("oom", "out of memory"),
    "segfault": ("segfault", "segmentation fault"),
    "fs-error": ("ext4", "xfs", "btrfs", "filesystem", "file system", "jbd2"),
    "io-error": ("i/o error", "io error", "blk_update", "medium error",
                 "disk", "storage"),
    "nvme": ("nvme",),
    "ata": ("ata", "sata"),
    "mce": ("machine check", "mce", "hardware error"),
    "edac": ("edac", "ecc"),
    "pcie-aer": ("aer", "pcie", "bus error"),
    "thermal": ("thermal", "temperature", "throttl", "overheat"),
    "gpu-amd": ("amdgpu", "gpu", "ring"),
    "gpu-nvidia": ("nvidia", "nvrm", "xid", "gpu"),
    "gpu-nouveau": ("nouveau", "gpu"),
    "gpu-intel": ("i915", "gpu", "drm", "display"),
    "usb": ("usb", "xhci", "hid"),
    "net-link": ("link", "nic", "network", "ethernet"),
    "nfs": ("nfs", "network", "server", "timeout"),
    "net-ddos": ("syn flood", "ddos", "network"),
    "security": ("audit", "apparmor", "selinux", "avc", "denied", "security"),
    "firmware": ("firmware", "microcode"),
    "power": ("suspend", "resume", "acpi", "hibernate", "power"),
    "lockdep": ("lockdep", "deadlock", "lock"),
    "rcu-stall": ("rcu", "stall"),
    "sanitizer": ("ubsan", "kfence", "use-after-free", "corrupt", "sanitizer"),
    "page-alloc": ("allocation failure", "page alloc", "memory"),
    "workqueue": ("workqueue",),
    "systemd-failed": ("systemd", "service", "unit", "failed to start"),
    "app-crash": ("core dump", "crash", "assert", "application", "corrupt", "abort"),
    "disk-space": ("no space", "enospc", "disk space", "filesystem full"),
}

_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
# dmesg -T: [Wed Nov 25 21:59:49 2026]
_DMESG_T_RE = re.compile(
    r"\[\s*(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+"
    r"(\d{2}):(\d{2}):(\d{2})\s+(\d{4})\]")
# journalctl short: Nov 25 21:59:49 host kernel: ...
_JOURNAL_RE = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+\S+\s+\S+:")


def parse_first_error_time(lines: list[str], blocks: list[Block],
                           now: datetime | None = None) -> datetime | None:
    """Wall-clock time of the first suspicious segment, if the log carries it.

    Handles dmesg -T (absolute) and journalctl short (year assumed, with a
    month-rollover guard). Raw dmesg with only monotonic seconds returns None.
    """
    now = now or datetime.now()
    for block in blocks:
        for n in range(block.start, min(block.end, block.start + 24) + 1):
            if n > len(lines):
                break
            line = lines[n - 1]
            m = _DMESG_T_RE.search(line)
            if m and m.group(1) in _MONTHS:
                month, day, hh, mm, ss, year = m.groups()
                try:
                    return datetime(int(year), _MONTHS[month], int(day),
                                    int(hh), int(mm), int(ss))
                except ValueError:
                    continue
            m = _JOURNAL_RE.match(line)
            if m and m.group(1) in _MONTHS:
                month, day, hh, mm, ss = m.groups()
                month_num = _MONTHS[month]
                year = now.year - 1 if month_num - now.month > 6 else now.year
                try:
                    return datetime(year, month_num, int(day), int(hh), int(mm), int(ss))
                except ValueError:
                    continue
    return None


def find_blocks(lines: list[str]) -> list[Block]:
    """Return suspicious segments sorted by line number and merged. If nothing matches, return a single whole-log block."""
    intervals: list[list] = []  # [start, end, [names]]
    for i, line in enumerate(lines):
        names = match_names(line)
        if names:
            _push(intervals, max(0, i - CONTEXT), min(len(lines) - 1, i + CONTEXT), names)
    if not intervals:
        # fallback: coarse level-word screen; if still nothing, hand the whole log to the model
        for i, line in enumerate(lines):
            if _generic_hit(line):
                _push(intervals, max(0, i - CONTEXT), min(len(lines) - 1, i + CONTEXT), ["level-keyword"])
    if not intervals:
        return [Block(start=1, end=len(lines), names=["whole-log"])]
    intervals.sort(key=lambda x: x[0])
    blocks: list[Block] = []
    for start, end, names in intervals:
        if blocks and start <= blocks[-1].end + 1:
            blocks[-1].end = max(blocks[-1].end, end)
            for n in names:
                if n not in blocks[-1].names:
                    blocks[-1].names.append(n)
        else:
            blocks.append(Block(start=start + 1, end=end + 1, names=list(names)))
    return blocks


def _push(intervals: list, start: int, end: int, names: list[str]) -> None:
    for iv in intervals:
        if start <= iv[1] and end >= iv[0]:  # overlap
            iv[0], iv[1] = min(iv[0], start), max(iv[1], end)
            for n in names:
                if n not in iv[2]:
                    iv[2].append(n)
            return
    intervals.append([start, end, list(names)])


def render_blocks(lines: list[str], blocks: list[Block], max_chars: int = 900_000) -> str:
    """Render as text with real line numbers; truncate by block order and note it if too long."""
    chunks = []
    for b in blocks:
        header = f"### Segment L{b.start}-{b.end} [{', '.join(b.names)}]"
        body = "\n".join(f"{n}: {lines[n - 1]}" for n in range(b.start, b.end + 1))
        chunks.append((header, body))
    total = sum(len(h) + len(bd) + 2 for h, bd in chunks)
    if total > max_chars and chunks:
        # over budget: trim EVERY segment's head+tail rather than dropping the
        # later ones — in chronological logs the newest events matter most
        # (sashiko trims contiguous runs inside quotes, never whole items)
        avg_line = max(1, total // max(1, sum(len(bd.splitlines()) for _, bd in chunks)))
        keep = max(10, max_chars // max(1, len(chunks)) // avg_line)
        slim = []
        for h, bd in chunks:
            ls = bd.splitlines()
            if len(ls) > keep:
                head = keep - keep // 2
                ls = ls[:head] + [f"... {len(ls) - keep} lines omitted ..."] + ls[-(keep - head):]
            slim.append((h, "\n".join(ls)))
        chunks = slim
    out = []
    for h, bd in chunks:
        out.append(f"{h}\n{bd}\n")
    return "\n".join(out)
