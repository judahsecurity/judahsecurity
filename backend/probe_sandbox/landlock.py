"""Landlock filesystem policy for probe jobs (n2, P78).

Each job the runner starts (one-shot script or command, PTY shell) is
restricted, on Linux kernels with Landlock, to:

* read and execute on the system paths a toolbox needs (``/usr``, ``/bin``,
  ``/lib*``, ``/etc``, ``/opt``, ``/proc``, ``/sys``, ``/dev``, the Python
  prefix, the Playwright browsers, ``/mnt/extra`` binds);
* read and write on its own job workspace (the working directory and, for a
  hunt task, the task workspace), ``/dev/shm`` and ``/dev/pts``, and the
  character devices ``/dev/null``, ``/dev/zero``, ``/dev/full``,
  ``/dev/random``, ``/dev/urandom``, ``/dev/tty`` and ``/dev/ptmx``.

Everything else, other jobs' directories under ``/tmp`` included, cannot be
written, and paths outside the list cannot be read. The container (read-only
root, dropped capabilities, per-job uid) stays the outer layer.

Mode (``PROBE_LANDLOCK``):

* ``best_effort`` (default): applied when the kernel supports it; when it
  does not, logged once and jobs run with container isolation only;
* ``required``: a job is refused when the policy cannot be built;
* ``off``: never applied.

Only the standard library (ctypes): the runner runs ``python -I``.

The ruleset is built in the runner (``prepare``), so a failure is known
before the job starts; the job's ``preexec_fn`` only sets ``no_new_privs``
and calls ``landlock_restrict_self`` (``enforce``). The handled rights are
the filesystem rights of ABI 1 to 3 (``IOCTL_DEV`` of ABI 5 is left to the
usual permission checks, so terminals keep working).

Idea from ARTEX's Landlock wrapper (landlock/, cmd/artex-exec-wrap); this is
an independent implementation.
"""

from __future__ import annotations

import ctypes
import os
import platform
import sys
import threading
from typing import Dict, Iterable, List, Optional

# Syscall numbers are shared by every architecture that has Landlock.
SYS_CREATE_RULESET, SYS_ADD_RULE, SYS_RESTRICT_SELF = 444, 445, 446
CREATE_RULESET_VERSION = 1
RULE_PATH_BENEATH = 1
PR_SET_NO_NEW_PRIVS = 38
O_PATH = getattr(os, "O_PATH", 0o10000000)

EXECUTE = 1 << 0
WRITE_FILE = 1 << 1
READ_FILE = 1 << 2
READ_DIR = 1 << 3
REMOVE_DIR = 1 << 4
REMOVE_FILE = 1 << 5
MAKE_CHAR = 1 << 6
MAKE_DIR = 1 << 7
MAKE_REG = 1 << 8
MAKE_SOCK = 1 << 9
MAKE_FIFO = 1 << 10
MAKE_BLOCK = 1 << 11
MAKE_SYM = 1 << 12
REFER = 1 << 13      # ABI 2
TRUNCATE = 1 << 14   # ABI 3

NAMES = {EXECUTE: "execute", WRITE_FILE: "write_file", READ_FILE: "read_file",
         READ_DIR: "read_dir", REMOVE_DIR: "remove_dir", REMOVE_FILE: "remove_file",
         MAKE_CHAR: "make_char", MAKE_DIR: "make_dir", MAKE_REG: "make_reg",
         MAKE_SOCK: "make_sock", MAKE_FIFO: "make_fifo", MAKE_BLOCK: "make_block",
         MAKE_SYM: "make_sym", REFER: "refer", TRUNCATE: "truncate"}
ABI1_RIGHTS = (1 << 13) - 1
FILE_RIGHTS = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE
MODES = ("off", "best_effort", "required")

SYSTEM_READ_PATHS = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc",
                     "/opt", "/app", "/proc", "/sys", "/dev", "/mnt/extra", "/var/lib")
DEVICE_FILES = ("/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom",
                "/dev/tty", "/dev/ptmx")
SHARED_WRITE_DIRS = ("/dev/shm", "/dev/pts")


class LandlockError(OSError):
    pass


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


_libc = None


def _syscall():
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
    return _libc


def mode() -> str:
    value = os.environ.get("PROBE_LANDLOCK", "best_effort").strip().lower().replace("-", "_")
    return value if value in MODES else "required"  # an unknown value fails closed


def handled_for_abi(abi: int) -> int:
    rights = ABI1_RIGHTS
    if abi >= 2:
        rights |= REFER
    if abi >= 3:
        rights |= TRUNCATE
    return rights


def read_only(handled: int) -> int:
    return (EXECUTE | READ_FILE | READ_DIR) & handled


def read_write(handled: int) -> int:
    # Everything handled but creating device nodes (needs CAP_MKNOD anyway).
    return handled & ~(MAKE_CHAR | MAKE_BLOCK)


def names(rights: int) -> List[str]:
    return [name for bit, name in sorted(NAMES.items()) if rights & bit]


def abi_version() -> int:
    """The kernel's Landlock ABI; 0 when unsupported (not Linux, ENOSYS, disabled)."""
    if platform.system() != "Linux":
        return 0
    try:
        libc = _syscall()
        value = libc.syscall(SYS_CREATE_RULESET, None, ctypes.c_size_t(0),
                             ctypes.c_uint32(CREATE_RULESET_VERSION))
    except (OSError, AttributeError):
        return 0
    return int(value) if value > 0 else 0


def _create_ruleset(handled: int) -> int:
    attr = _RulesetAttr(handled)
    fd = _syscall().syscall(SYS_CREATE_RULESET, ctypes.byref(attr), ctypes.c_size_t(ctypes.sizeof(attr)),
                            ctypes.c_uint32(0))
    if fd < 0:
        err = ctypes.get_errno()
        raise LandlockError(err, f"landlock_create_ruleset: {os.strerror(err)}")
    return int(fd)


def _add_path(ruleset_fd: int, path: str, rights: int) -> int:
    """Add one path-beneath rule; returns the rights granted (file rights only on a file)."""
    fd = os.open(path, O_PATH | os.O_CLOEXEC)
    try:
        import stat

        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            rights &= FILE_RIGHTS
        if not rights:
            return 0
        attr = _PathBeneathAttr(rights, fd)
        result = _syscall().syscall(SYS_ADD_RULE, ctypes.c_int(ruleset_fd), ctypes.c_int(RULE_PATH_BENEATH),
                                    ctypes.byref(attr), ctypes.c_uint32(0))
        if result < 0:
            err = ctypes.get_errno()
            raise LandlockError(err, f"landlock_add_rule {path}: {os.strerror(err)}")
        return rights
    finally:
        os.close(fd)


def system_read_paths(extra: Iterable[str] = ()) -> List[str]:
    candidates = list(SYSTEM_READ_PATHS) + [sys.prefix, sys.base_prefix] + list(extra)
    for name in ("PLAYWRIGHT_BROWSERS_PATH", "PROWL_ADB_SHIM_DIR"):
        if os.environ.get(name):
            candidates.append(os.environ[name])
    out: List[str] = []
    for path in candidates:
        path = os.path.realpath(path) if path else ""
        if path and path not in out and os.path.exists(path):
            out.append(path)
    return out


class Prepared:
    """A built ruleset for one job (or none) and what it grants."""

    __slots__ = ("fd", "report", "refusal")

    def __init__(self, fd: Optional[int], report: Dict, refusal: str = "") -> None:
        self.fd = fd
        self.report = report
        self.refusal = refusal

    def close(self) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None


_warned = threading.Event()


def _warn_once(text: str) -> None:
    if not _warned.is_set():
        _warned.set()
        print(f"probe-runner: Landlock {text}; jobs run with container isolation only "
              "(PROBE_LANDLOCK=required refuses them instead)", file=sys.stderr, flush=True)


def prepare(write_dirs: Iterable[str], read_dirs: Iterable[str] = (), *,
            current_mode: Optional[str] = None, abi: Optional[int] = None) -> Prepared:
    """Build the job's ruleset. ``refusal`` set means: do not start the job."""
    current_mode = current_mode or mode()
    report: Dict = {"mode": current_mode, "abi": 0, "applied": False}
    if current_mode == "off":
        return Prepared(None, report)
    abi = abi_version() if abi is None else abi
    report["abi"] = abi
    if abi <= 0:
        report["reason"] = "kernel without Landlock"
        if current_mode == "required":
            return Prepared(None, report, "Landlock is required (PROBE_LANDLOCK=required) "
                                          "but this kernel does not support it")
        _warn_once("is not supported by this kernel")
        return Prepared(None, report)
    handled = handled_for_abi(abi)
    ro, rw = read_only(handled), read_write(handled)
    fd = None
    try:
        fd = _create_ruleset(handled)
        rules: List[Dict] = []
        for path in system_read_paths(read_dirs):
            rules.append({"path": path, "access": names(_add_path(fd, path, ro))})
        for path in DEVICE_FILES:
            if os.path.exists(path):
                rules.append({"path": path, "access": names(_add_path(fd, path, READ_FILE | WRITE_FILE))})
        for path in list(SHARED_WRITE_DIRS) + [d for d in write_dirs if d]:
            if os.path.isdir(path):
                rules.append({"path": path, "access": names(_add_path(fd, path, rw))})
    except (OSError, LandlockError) as exc:
        if fd is not None:
            os.close(fd)
        report["reason"] = f"ruleset not built: {exc}"[:300]
        if current_mode == "required":
            return Prepared(None, report, f"Landlock policy could not be built: {exc}"[:300])
        _warn_once(f"policy could not be built ({exc})")
        return Prepared(None, report)
    report.update(applied=True, handled=names(handled),
                  read_only=names(ro), read_write=names(rw), rules=rules)
    return Prepared(fd, report)


def enforce(ruleset_fd: int) -> None:
    """In the job process (preexec_fn): no_new_privs, restrict, close the fd."""
    libc = _syscall()
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise LandlockError(err, "prctl(PR_SET_NO_NEW_PRIVS) failed")
    if libc.syscall(SYS_RESTRICT_SELF, ctypes.c_int(ruleset_fd), ctypes.c_uint32(0)) != 0:
        err = ctypes.get_errno()
        raise LandlockError(err, f"landlock_restrict_self: {os.strerror(err)}")
    try:
        os.close(ruleset_fd)
    except OSError:
        pass


def status() -> Dict:
    """For the runner's self-report: mode, kernel ABI and the base permissions."""
    current = mode()
    abi = abi_version()
    handled = handled_for_abi(abi) if abi > 0 else 0
    effective = ("off" if current == "off" else
                 "enforced" if abi > 0 else
                 "refusing jobs" if current == "required" else "unavailable (container isolation only)")
    return {"mode": current, "abi": abi, "effective": effective,
            "handled": names(handled),
            "read_only": names(read_only(handled)), "read_write": names(read_write(handled)),
            "read_only_paths": system_read_paths() if abi > 0 else [],
            "read_write_paths": ["<job workspace>", *SHARED_WRITE_DIRS],
            "device_files": [p for p in DEVICE_FILES if os.path.exists(p)]}


__all__ = ["prepare", "enforce", "status", "abi_version", "mode", "Prepared", "LandlockError"]
