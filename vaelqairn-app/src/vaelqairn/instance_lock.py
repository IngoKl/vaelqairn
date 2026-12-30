"""One app per data directory.

At start-up the app marks every run that is still active as interrupted: nothing else can be running
them. A second app on the same directory would do that to the first one's live runs, so each app holds
an operating-system lock on ``vaelqairn.lock``. The system releases it when the process ends, however it
ends, so a crash leaves nothing to clean up. The standalone beacon server only adds hits and takes no
lock."""

from __future__ import annotations

import logging
import os
import sys
from io import FileIO
from pathlib import Path

log = logging.getLogger("vaelqairn")

LOCK_FILE = "vaelqairn.lock"
#: The locked byte lies past the address stored in the file: Windows also blocks reads of locked bytes.
_LOCK_AT = 4096


class DataDirInUseError(RuntimeError):
    """Another Vaelqairn process uses the data directory. ``url``: where it answers, if it said so."""

    def __init__(self, data_dir: Path, url: str) -> None:
        self.url = url
        where = f" at {url}" if url else ""
        super().__init__(f"Vaelqairn is already running{where} on the data directory {data_dir}.")


if sys.platform == "win32":
    import msvcrt

    def _lock(f: FileIO) -> None:
        f.seek(_LOCK_AT)
        msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)

    def _unlock(f: FileIO) -> None:
        f.seek(_LOCK_AT)
        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _lock(f: FileIO) -> None:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock(f: FileIO) -> None:
        fcntl.flock(f, fcntl.LOCK_UN)


class InstanceLock:
    """The lock on a data directory: :meth:`acquire` it before opening the database."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self._file: FileIO | None = None

    def acquire(self, url: str = "") -> None:
        """Take the lock and store ``url`` for whoever finds it taken; :class:`DataDirInUseError` when
        another process holds it."""
        path = self.data_dir / LOCK_FILE
        path.touch()
        # Unbuffered: a buffered read would reach the locked byte, which Windows refuses.
        f = FileIO(path, "r+")
        try:
            _lock(f)
        except (BlockingIOError, PermissionError):
            f.seek(0)
            holder = f.read(1024).decode("utf-8", "replace").strip()
            f.close()
            raise DataDirInUseError(self.data_dir, holder) from None
        except OSError as e:  # e.g. a network share without locks: start anyway, as before the lock existed
            log.warning("Could not lock the data directory (%s): do not start Vaelqairn on it twice", e)
        f.seek(0)
        f.truncate()
        f.write(url.encode())
        f.flush()
        self._file = f

    def release(self) -> None:
        if self._file is None:
            return
        try:
            _unlock(self._file)
        except OSError:  # it was never locked (see acquire); closing is all there is to do
            pass
        self._file.close()
        self._file = None


def own_url() -> str:
    """The address ``serve`` announced for this process, or an empty string."""
    from vaelqairn.web_guard import url_host

    port = os.environ.get("VAELQAIRN_PORT")
    return f"http://{url_host(os.environ.get('VAELQAIRN_BIND_HOST') or '127.0.0.1')}:{port}" if port else ""
