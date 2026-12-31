"""Run a test daemon until its LocalAPI socket is usable, then stop it."""
from contextlib import contextmanager
import subprocess
import time


@contextmanager
def daemon_running(binary, args, socket, log, *, env=None):
    daemon = subprocess.Popen(
        [binary, "--tun=userspace-networking", "--state=mem:", *args, "--socket=" + str(socket)],
        stdout=log, stderr=log, env=env,
    )
    try:
        for _ in range(100):
            if socket.exists() or daemon.poll() is not None:
                break
            time.sleep(.03)
        if not socket.exists():
            details = ""
            if log.readable():
                log.seek(0)
                details = "\n" + log.read()
            raise SystemExit(f"{binary}: fix daemon startup so it creates its LocalAPI socket.{details}")
        yield daemon
    finally:
        daemon.terminate()
        daemon.wait(timeout=5)
