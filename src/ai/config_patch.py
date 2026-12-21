"""Only invoked after OpsLink has consumed a specific hash-bound HAProxy approval."""

import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

RULE = re.compile(
    r"([ \t]*)(maxconn|nbthread|tune\.(?:bufsize|maxrewrite)|timeout (?:client|server|connect))([ \t]+)([1-9][0-9]{0,8}[smh]?)"
)


def check(value):
    if not value:
        raise ValueError("conflict")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identical(path, prev):
    current = path.lstat()
    return all(
        getattr(current, k) == getattr(prev, k)
        for k in (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_gid",
            "st_mode",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
    )


def stage(source, raw, attrs, dest):
    with os.fdopen(dest, "wb") as out:
        out.write(raw)
        out.flush()
        if (
            os.fstat(out.fileno()).st_uid != attrs.st_uid
            or os.fstat(out.fileno()).st_gid != attrs.st_gid
        ):
            os.fchown(out.fileno(), attrs.st_uid, attrs.st_gid)
        os.fchmod(out.fileno(), stat.S_IMODE(attrs.st_mode))
        for k in os.listxattr(source):
            os.setxattr(out.fileno(), k, os.getxattr(source, k))
        os.fsync(out.fileno())


def validate(path):
    return subprocess.run(
        ["haproxy", "-c", "-f", str(path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=8,
        check=False,
    ).returncode


def apply(req):
    path = Path(req["path"])
    check(path.is_absolute() and path.resolve() == path)
    attrs = path.lstat()
    check(
        stat.S_ISREG(attrs.st_mode) and attrs.st_nlink == 1 and attrs.st_size <= 262144
    )
    ident = str(uuid.UUID(req["id"]))
    backup = path.with_name(path.name + ".opslink." + ident + ".bak")
    with path.open("rb") as src:
        fcntl.flock(src, fcntl.LOCK_EX | fcntl.LOCK_NB)
        original = src.read(262145)
        check(identical(path, attrs) and sha(original) == req["sha256"])
        lines = original.decode().splitlines(keepends=True)
        idx = req["line"] - 1
        check(0 <= idx < len(lines))
        old = lines[idx].rstrip("\n\r")
        check(old == req["before"] and old != req["after"])
        a, b = RULE.fullmatch(old), RULE.fullmatch(req["after"])
        check(a and b and a.groups()[:3] == b.groups()[:3])
        lines[idx] = req["after"] + lines[idx][len(old) :]
        candidate = "".join(lines).encode()
        fd, tmp = tempfile.mkstemp(
            dir=path.parent, prefix=".opslink-" + ident + "-", suffix=".cfg"
        )
        try:
            stage(path, candidate, attrs, fd)
            rc = validate(tmp)
            if rc:
                return {
                    "status": "failed",
                    "exit_code": rc,
                    "error_type": "candidate_invalid",
                    "changed": False,
                }
            check(identical(path, attrs) and sha(path.read_bytes()) == req["sha256"])
            stage(
                path,
                original,
                attrs,
                os.open(
                    backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
                ),
            )
            check(sha(backup.read_bytes()) == req["sha256"] and identical(path, attrs))
            check(sha(Path(tmp).read_bytes()) == sha(candidate))
            os.replace(tmp, path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            return {
                "status": "succeeded",
                "exit_code": 0,
                "backup": str(backup),
                "changed": True,
                "old_hash": sha(original),
                "new_hash": sha(candidate),
                "reloaded": False,
                "stdout": "Configuration replaced, reload requires separate approval.",
            }
        finally:
            Path(tmp).unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        result = apply(json.load(sys.stdin))
    except ValueError:
        result = {
            "status": "failed",
            "error_type": "configuration_conflict",
            "changed": False,
        }
    except Exception:
        result = {"status": "unknown", "error_type": "file_operation_interrupted"}
    print(json.dumps(result))
