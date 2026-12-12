# SPDX-License-Identifier: Apache-2.0
"""A bounded loopback IRRd peer for the two irrresolve subcommands."""

import argparse
import re
import select
import socket
import subprocess
import sys
import unittest
from pathlib import Path


FIXTURES = Path(__file__).resolve().parents[1] / "Tests" / "Fixtures"
HOST = "127.0.0.1"
TIMEOUT = 8


def frame(text):
    payload = (text + "\n").encode("ascii")
    return f"A{len(payload)}\n".encode("ascii") + payload + b"C\n"


class LabTests(unittest.TestCase):
    @classmethod
    def main(cls):
        parser = argparse.ArgumentParser(description=f"Test irrresolve {cls.kind} against {cls.name} over loopback.")
        parser.add_argument("binary", type=Path, help="path to the built irrresolve executable")
        cls.binary = str(parser.parse_args().binary.resolve(strict=True))
        unittest.main(argv=[sys.argv[0]], verbosity=2)

    def fixture_reply(self):
        # CHANGE: The lab snapshots have one attribute per line and an acyclic
        # hierarchy. Keep duplicate paths and fixture order; never send the oracle.
        records = {}
        snapshot = FIXTURES / self.name / "LABA.rpsl"
        for block in snapshot.read_text(encoding="ascii").strip().split("\n\n"):
            fields = dict(re.findall(r"^([a-z0-9-]+):[ \t]+(.+)$", block, re.MULTILINE))
            if self.kind in fields and fields["source"] == "LABA":
                records[fields[self.kind]] = [
                    item for key in ("members", "mp-members") if key in fields
                    for item in fields[key].split(", ")
                ]

        def expand(name):
            for member in records[name]:
                if member in records:
                    yield from expand(member)
                else:
                    yield member

        return frame(" ".join(expand(self.name)))

    def invoke(self, flags, reply=None, *, valid_reply=True, root=None):
        """Serve at most one synchronous, bounded session; None means no I/O is permitted."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind((HOST, 0))
            listener.listen(1)
            listener.settimeout(TIMEOUT)
            port = listener.getsockname()[1]
            args = [
                self.binary, self.kind, "--host", HOST, "--port", str(port),
                "--sources", "laba", *flags, self.name.lower() if root is None else root,
            ]
            with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as proc:
                try:
                    if reply is not None:
                        connection, _ = listener.accept()
                        with connection:
                            connection.settimeout(TIMEOUT)
                            with connection.makefile("rb") as stream:
                                # Include a second discovered source to prove that the CLI
                                # reports the selected list, not the advertised default list.
                                script = [
                                    (b"!!\n", None),
                                    (b"!n irrresolve\n", b"C\n"),
                                    (b"!s-lc\n", frame("ALT,LABA")),
                                    (b"!sLABA\n", b"C\n"),
                                    (f"!i{self.name},1\n".encode("ascii"), reply),
                                ]
                                if valid_reply:
                                    script.append((b"!q\n", None))
                                for request, response in script:
                                    self.assertEqual(stream.readline(512), request)
                                    if response is not None:
                                        connection.sendall(response)
                                if valid_reply:
                                    self.assertEqual(stream.read(1), b"", "unexpected command after !q")
                    stdout, stderr = proc.communicate(timeout=TIMEOUT)
                    # A connection even to an unaccepted socket is observable in the backlog.
                    self.assertFalse(select.select([listener], [], [], 0)[0], "unexpected connection")
                    return proc.returncode, stdout, stderr, port
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.communicate(timeout=TIMEOUT)
