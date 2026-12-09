"""Exec a non-agent process without the ability to reacquire host privileges."""
import ctypes
import os
import sys

libc = ctypes.CDLL(None, use_errno=True)
if os.geteuid() == 0 or libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
    sys.exit("ContextForge requires a non-root identity with no-new-privileges")
if os.access("/var/run/docker.sock", os.R_OK | os.W_OK):
    sys.exit("Refusing to start ContextForge with access to the Docker socket")
os.execv(sys.argv[1], sys.argv[1:])
