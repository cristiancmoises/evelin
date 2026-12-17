# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Read genuine release archives in tests without running their payloads."""

from contextlib import contextmanager
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile


@contextmanager
def open_zupt_tar(path):
    path = Path(path)
    if path.suffix != ".zupt":
        raise AssertionError("expected a .zupt release archive")
    tool = shutil.which("zupt")
    if tool is None:
        raise AssertionError("zupt is a release archive test prerequisite")
    with tempfile.TemporaryDirectory(prefix="evelin-archive-read-") as temporary:
        directory = Path(temporary)
        for command in ([tool, "test", str(path)],
                        [tool, "extract", "--threads", "1", "--output", str(directory), str(path)]):
            subprocess.run(command, check=True, capture_output=True, timeout=20)
        payload = directory / (path.stem + ".tar")
        if list(directory.iterdir()) != [payload] or payload.is_symlink():
            raise AssertionError("archive must contain exactly its named regular tar")
        with tarfile.open(payload, "r:") as archive:
            yield archive
