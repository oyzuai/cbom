"""Runs what isn't trusted: no network, no secrets, and nothing to write to but
one folder. Nothing outside may write to that folder once something ran in it, or
follow a link in it, because a link there can lead anywhere.

The box is gVisor. A program in it talks to gVisor's kernel, which is an ordinary
program itself, and not to that of the machine. No right on the machine is needed."""

import json
import os
import shutil
import signal
import subprocess
import tempfile
import uuid

SYSTEM = ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64"]
# Only what compilers and the linker look up by itself. Nothing of the host.
SETTINGS = ["/etc/alternatives", "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d"]
MOST_OUTPUT = 64 << 20
MOST_FILE = 4 << 30


class Failed(Exception):
    """The program in the box didn't end well."""


def run(command, work, read=(), env=None, seconds=600):
    """What the command writes. `work` is /work in the box, the only place that
    stays, and each folder in `read` has the same path as outside."""
    runsc = shutil.which("runsc")
    if not runsc:
        raise Failed("gVisor's runsc isn't installed, and nothing runs without a box")
    if os.getuid() == 0:
        raise Failed("the box is made without rights, so run this as an ordinary user")
    with tempfile.TemporaryDirectory(prefix="box-") as folder:
        bundle = os.path.join(folder, "bundle")
        os.makedirs(os.path.join(bundle, "root"))
        with open(os.path.join(bundle, "config.json"), "w") as out:
            json.dump(description(command, work, read, env, os.path.join(bundle, "root")), out)
        name = f"box-{uuid.uuid4().hex}"
        call = [runsc, "--rootless", "--network=none", "--ignore-cgroups", f"--root={folder}/state"]
        # A file and not a pipe, so that a program can't fill our memory.
        with tempfile.TemporaryFile() as out:
            child = subprocess.Popen(
                [*call, "run", f"--bundle={bundle}", name],
                stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True,
            )
            try:
                code = child.wait(seconds)
            except subprocess.TimeoutExpired:
                subprocess.run([*call, "kill", name, "KILL"], capture_output=True, timeout=60)
                raise Failed(f"took more than {seconds} seconds: {command[0]}") from None
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
            out.seek(0)
            text = out.read(MOST_OUTPUT).decode("utf-8", "replace")
    if code:
        raise Failed(f"{command[0]} ended with {code}: {text[-3000:]}")
    return text


def description(command, work, read, env, root):
    """The box in the words of the Open Container Initiative."""
    mounts = [
        {"destination": "/proc", "type": "proc", "source": "proc"},
        {"destination": "/dev", "type": "tmpfs", "source": "tmpfs"},
        {"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": ["size=1g"]},
    ]
    for path in SYSTEM + SETTINGS:
        if os.path.islink(path):
            target = os.path.join(root, path[1:])
            os.makedirs(os.path.dirname(target), exist_ok=True)
            os.symlink(os.readlink(path), target)
        elif os.path.exists(path):
            mounts.append({"destination": path, "type": "bind", "source": path, "options": ["ro", "rbind"]})
    for path in map(str, read):
        mounts.append({"destination": path, "type": "bind", "source": path, "options": ["ro", "rbind"]})
    mounts.append({"destination": "/work", "type": "bind", "source": str(work), "options": ["rw", "rbind"]})
    settings = {"PATH": "/usr/bin:/bin", "HOME": "/work", "LANG": "C.UTF-8", **(env or {})}
    limits = {"RLIMIT_CORE": 0, "RLIMIT_FSIZE": MOST_FILE, "RLIMIT_NOFILE": 4096}
    return {
        "ociVersion": "1.0.0",
        "hostname": "box",
        "root": {"path": root, "readonly": True},
        "mounts": mounts,
        "process": {
            # Root in the box, and nobody outside: without a right there and here.
            "user": {"uid": 0, "gid": 0},
            "capabilities": {},
            "noNewPrivileges": True,
            "rlimits": [{"type": name, "hard": most, "soft": most} for name, most in limits.items()],
            "args": [str(part) for part in command],
            "env": [f"{name}={value}" for name, value in settings.items()],
            "cwd": "/work",
        },
        "linux": {"namespaces": [{"type": one} for one in ("pid", "ipc", "uts", "mount", "network")]},
    }
