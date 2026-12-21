"""Appended to the fixed diagnostic library only in the approved write executor."""

import json
import os
import signal
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from diagnostic import Unavailable, require, reload_identity


def reload_master(req):
    expected = req["expected"]
    # A pidfd can only address this particular process, even after PID reuse.
    fd = os.pidfd_open(expected["master"]["pid"])
    try:
        require(reload_identity(req["target"]) == expected, "reload_conflict")
        signal.pidfd_send_signal(fd, signal.SIGUSR2)
    finally:
        os.close(fd)
    return {
        "status": "succeeded",
        "exit_code": 0,
        "signal_sent": True,
        "prior": expected,
        "stdout": "SIGUSR2 delivered. A new healthy worker still needs verification.",
    }


try:
    reply = reload_master(json.load(sys.stdin))
except Unavailable:
    reply = {"status": "failed", "error_type": "reload_conflict"}
except Exception:
    reply = {"status": "unknown", "error_type": "reload_interrupted"}
print(json.dumps(reply))
