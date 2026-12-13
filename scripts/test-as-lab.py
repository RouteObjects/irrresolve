#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Test a built irrresolve against a scripted, loopback-only IRRd peer (not a real server)."""

import json

from irrd_lab import FIXTURES, HOST, LabTests, frame


# Both files are verbatim from swift-irrd-client 0.2.0, Tests/Fixtures/AS-LAB
# (asns.txt is upstream's expected/asns.txt).
FIXTURE = FIXTURES / "AS-LAB"


class ASLabTests(LabTests):
    kind = "as-set"
    name = "AS-LAB"

    def test_raw_and_explicit_raw(self):
        expected = (FIXTURE / "asns.txt").read_bytes()
        for flags in [[], ["--raw"]]:
            with self.subTest(flags=flags):
                code, stdout, stderr, _ = self.invoke(flags, self.fixture_reply())
                self.assertEqual((code, stdout, stderr), (0, expected, b""))

    def test_json_with_members_and_empty_not_found(self):
        asns = [int(line[2:]) for line in (FIXTURE / "asns.txt").read_bytes().splitlines()]
        for flags, reply, expected in [(["--json"], self.fixture_reply(), asns), (["-j"], b"D\n", [])]:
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
    ASLabTests.main()
