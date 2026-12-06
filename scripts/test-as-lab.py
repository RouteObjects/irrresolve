#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Test a built irrresolve against a scripted, loopback-only IRRd peer (not a real server)."""

import argparse
import json
import re
import select
import socket
import subprocess
import sys
import unittest
from pathlib import Path


FIXTURE = Path(__file__).resolve().parents[1] / "Tests" / "Fixtures" / "AS-LAB"
HOST = "127.0.0.1"
TIMEOUT = 8


def frame(text):
    payload = (text + "\n").encode("ascii")
    return f"A{len(payload)}\n".encode("ascii") + payload + b"C\n"


def fixture_reply():
    # Both files are verbatim from swift-irrd-client 0.2.0, Tests/Fixtures/AS-LAB
    # (asns.txt is upstream's expected/asns.txt). Never use the expected output to
    # generate the wire reply: the shared ASN must occur twice, and out of order.
    records = {}
    for block in (FIXTURE / "LABA.rpsl").read_text(encoding="ascii").strip().split("\n\n"):
        fields = dict(re.findall(r"^([a-z0-9-]+):[ \t]+(.+)$", block, re.MULTILINE))
        if "as-set" in fields and fields["source"] == "LABA":
            records[fields["as-set"]] = fields["members"].split(", ")
    direct, child = records["AS-LAB"]
    return frame(" ".join([direct, *records[child]]))


class ASLabTests(unittest.TestCase):
    def invoke(self, flags, reply=None, *, valid_reply=True, root="as-lab"):
        """Serve at most one synchronous, bounded session; None means no I/O is permitted."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind((HOST, 0))
            listener.listen(1)
            listener.settimeout(TIMEOUT)
            port = listener.getsockname()[1]
            args = [
                self.binary, "as-set", "--host", HOST, "--port", str(port),
                "--sources", "laba", *flags, root,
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
                                    (b"!iAS-LAB,1\n", reply),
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

    def test_raw_and_explicit_raw(self):
        expected = (FIXTURE / "asns.txt").read_bytes()
        for flags in [[], ["--raw"]]:
            with self.subTest(flags=flags):
                code, stdout, stderr, _ = self.invoke(flags, fixture_reply())
                self.assertEqual((code, stdout, stderr), (0, expected, b""))

    def test_json_with_members_and_empty_not_found(self):
        asns = [int(line[2:]) for line in (FIXTURE / "asns.txt").read_bytes().splitlines()]
        for flags, reply, expected in [(["--json"], fixture_reply(), asns), (["-j"], b"D\n", [])]:
            with self.subTest(flags=flags):
                code, stdout, stderr, port = self.invoke(flags, reply)
                self.assertEqual((code, stderr), (0, b""))
                self.assertTrue(stdout.endswith(b"\n") and not stdout.endswith(b"\n\n"))
                document = json.loads(stdout)
                self.assertEqual(document, {
                    "schemaVersion": 1, "kind": "as-set", "name": "AS-LAB", "members": expected,
                    "query": {"host": HOST, "port": port, "sources": ["LABA"], "mode": "server-recursive"},
                })
                self.assertIs(type(document["schemaVersion"]), int)
                self.assertIs(type(document["query"]["port"]), int)
                self.assertTrue(all(type(member) is int for member in document["members"]))

    def test_empty_raw_is_zero_bytes(self):
        code, stdout, stderr, _ = self.invoke([], b"C\n")
        self.assertEqual((code, stdout, stderr), (0, b"", b""))

    def test_malformed_wire_member_never_leaks_partial_output(self):
        for flags in [[], ["--json"]]:
            with self.subTest(flags=flags):
                code, stdout, stderr, _ = self.invoke(flags, frame("AS64496 AS-NOT-AN-ASN"), valid_reply=False)
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, b"")
                self.assertTrue(stderr.strip())

    def test_invalid_arguments_do_not_connect(self):
        for flags, root in [(["--raw", "--json"], "AS-LAB"), ([], "AS64496")]:
            with self.subTest(flags=flags, root=root):
                code, stdout, stderr, _ = self.invoke(flags, root=root)
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, b"")
                self.assertTrue(stderr.strip())

    def test_server_rejection_is_safe_for_terminal(self):
        code, stdout, stderr, _ = self.invoke([], b"F denied\x1b[31m" + b"x" * 1024 + b"\n", valid_reply=False)
        self.assertNotEqual(code, 0)
        self.assertEqual(stdout, b"")
        self.assertIn(b"denied", stderr)
        self.assertNotIn(b"\x1b", stderr)
        self.assertNotIn(b"x" * 300, stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="path to the built irrresolve executable")
    ASLabTests.binary = str(parser.parse_args().binary.resolve(strict=True))
    unittest.main(argv=[sys.argv[0]], verbosity=2)
