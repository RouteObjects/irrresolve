#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check irrresolve route-set against the frozen RS-LAB data over loopback."""

import json
from ipaddress import ip_network

from irrd_lab import FIXTURES, HOST, LabTests, frame


EXPECTED = FIXTURES / "RS-LAB" / "expected"


class RSLabTests(LabTests):
    kind = "route-set"
    name = "RS-LAB"

    def test_raw_selectors(self):
        for flags, family in [
            ([], "ipv4"), (["-4"], "ipv4"), (["--raw"], "ipv4"),
            (["-6"], "ipv6"), (["-6", "--raw"], "ipv6"),
        ]:
            with self.subTest(flags=flags):
                expected = (EXPECTED / f"{family}.txt").read_bytes()
                code, stdout, stderr, _ = self.invoke(flags, self.fixture_reply())
                self.assertEqual((code, stdout, stderr), (0, expected, b""))

    def check_json(self, flags, reply, family, expected):
        code, stdout, stderr, port = self.invoke(flags, reply)
        self.assertEqual((code, stderr), (0, b""))
        self.assertTrue(stdout.endswith(b"\n") and not stdout.endswith(b"\n\n"))
        document = json.loads(stdout)
        self.assertEqual(document, {
            "schemaVersion": 1, "kind": "route-set", "name": "RS-LAB",
            "family": family, "selectors": expected,
            "query": {"host": HOST, "port": port, "sources": ["LABA"], "mode": "server-recursive"},
        })
        self.assertIs(type(document["schemaVersion"]), int)
        self.assertIs(type(document["query"]["port"]), int)
        for row in document["selectors"]:
            self.assertIs(type(row["minLength"]), int)
            self.assertIs(type(row["maxLength"]), int)
        return document["selectors"]

    def test_json_and_announcement_decisions(self):
        for flags, family in [(["--json"], "ipv4"), (["-6", "-j"], "ipv6")]:
            with self.subTest(family=family):
                oracle = json.loads((EXPECTED / f"{family}.json").read_bytes())
                rows = self.check_json(flags, self.fixture_reply(), family, oracle["selectors"])
                # CHANGE: Exercise the CLI's actual JSON, not a second copy of
                # the expected bounds. Address coverage alone is insufficient.
                for field, expected, count in [("matches", True, 12), ("nonMatches", False, 14)]:
                    self.assertEqual(len(oracle[field]), count)
                    for text in oracle[field]:
                        candidate = ip_network(text)
                        matched = any(
                            candidate.subnet_of(ip_network(row["base"]))
                            and row["minLength"] <= candidate.prefixlen <= row["maxLength"]
                            for row in rows
                        )
                        self.assertEqual(matched, expected, text)

    def test_empty_not_found_and_omitted_family(self):
        for flag, family, reply in [
            ("-4", "ipv4", b"C\n"), ("-6", "ipv6", b"D\n"),
            ("-6", "ipv6", frame("192.0.2.0/24")), ("-4", "ipv4", frame("2001:db8::/48")),
        ]:
            with self.subTest(flag=flag, reply=reply):
                code, stdout, stderr, _ = self.invoke([flag], reply)
                self.assertEqual((code, stdout, stderr), (0, b"", b""))
                self.check_json([flag, "--json"], reply, family, [])

    def test_malformed_other_family_rejects_the_entire_reply(self):
        for flags, payload in [
            (["-4"], "192.0.2.0/24 2001:db8::/48^129"),
            (["-6", "--json"], "2001:db8::/48 192.0.2.1/24"),
        ]:
            with self.subTest(flags=flags):
                code, stdout, stderr, _ = self.invoke(flags, frame(payload), valid_reply=False)
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, b"")
                self.assertTrue(stderr.strip())

    def test_invalid_arguments_do_not_connect(self):
        for flags, root in [(["-4", "-6"], "RS-LAB"), (["--raw", "-j"], "RS-LAB"), ([], "AS-LAB")]:
            with self.subTest(flags=flags, root=root):
                code, stdout, stderr, _ = self.invoke(flags, root=root)
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, b"")
                self.assertTrue(stderr.strip())


if __name__ == "__main__":
    RSLabTests.main()
