"""Runs what isn't trusted: no network, no secrets, and nothing to write to but
one folder. Nothing outside may write to that folder once something ran in it, or
follow a link in it, because a link there can lead anywhere. It is a container made by bubblewrap and not a virtual machine, so
only releases that their own publishers signed for with a checksum may run in it."""

import os
import shutil
import signal
import subprocess
import tempfile

SYSTEM = ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64"]
# Only what compilers and the linker look up by itself. Nothing of the host.
SETTINGS = ["/etc/alternatives", "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d"]
MOST_OUTPUT = 64 << 20


class Failed(Exception):
    """The program in the box didn't end well."""


def run(command, work, read=(), env=None, seconds=600):
    """What the command writes. `work` is /work in the box, the only place that
    stays, and each folder in `read` has the same path as outside."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise Failed("bubblewrap isn't installed, and nothing runs without a box")
    call = [bwrap, "--unshare-all", "--unshare-user", "--die-with-parent", "--new-session", "--clearenv"]
    call += ["--cap-drop", "ALL", "--uid", "1000", "--gid", "1000"]
    for path in SYSTEM + SETTINGS:
        if os.path.islink(path):
            call += ["--symlink", os.readlink(path), path]
        elif os.path.exists(path):
            call += ["--ro-bind", path, path]
    call += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    for path in read:
        call += ["--ro-bind", str(path), str(path)]
    call += ["--bind", str(work), "/work", "--chdir", "/work"]
    settings = {"PATH": "/usr/bin:/bin", "HOME": "/work", "LANG": "C.UTF-8", **(env or {})}
    for name, value in settings.items():
        call += ["--setenv", name, value]
    limits = ["prlimit", "--core=0", "--fsize=4294967296", "--nofile=4096"]
    # A file and not a pipe, so that a program can't fill our memory.
    with tempfile.TemporaryFile() as out:
        child = subprocess.Popen(
            limits + call + ["--"] + [str(part) for part in command],
            stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True,
        )
        try:
            code = child.wait(seconds)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
            raise Failed(f"took more than {seconds} seconds: {command[0]}") from None
        out.seek(0)
        text = out.read(MOST_OUTPUT).decode("utf-8", "replace")
    if code:
        raise Failed(f"{command[0]} ended with {code}: {text[-3000:]}")
    return text
