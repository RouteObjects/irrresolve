# SPDX-License-Identifier: Apache-2.0
"""Portable regression tests for the macOS-only validation workflow."""

import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import packet
import validate as v


class DeveloperIDTests(unittest.TestCase):
    details = ("CodeDirectory v=20500 size=1234 flags=0x10000(runtime) hashes=1+2\n"
               "TeamIdentifier=TEST123456\nTimestamp=Dec 18, 2026 at 12:00 PM")
    binary = Path("irrresolve")

    def setUp(self):
        self.policy = {
            "teamID": "TEST123456",
            "identifiers": {tool: "com.routeobjects." + tool for tool in v.TOOLS},
            "sha256": {tool: {"aarch64": "a" * 64, "x86_64": "b" * 64} for tool in v.TOOLS},
        }

    def test_signed_policy_is_explicit_and_complete(self):
        self.assertIsNone(v.signing_policy({"runtime": v.UNBUNDLED}))
        manifest = {"runtime": v.UNBUNDLED, "developerID": self.policy}
        self.assertEqual(v.signing_policy(manifest), self.policy)
        with self.assertRaises(SystemExit):
            v.signing_policy(dict(manifest, runtime="a" * 64))
        for invalid in (None, {}, dict(self.policy, teamID='not "safe"'),
                        dict(self.policy, identifiers={}), dict(self.policy, sha256={})):
            with self.subTest(policy=invalid), self.assertRaises(SystemExit):
                v.signing_policy(dict(manifest, developerID=invalid))

    def test_packet_requires_accepted_matching_policy(self):
        manifest = {"runtime": v.UNBUNDLED}
        darwin = {"developerID": self.policy, "notarization": {"status": "Accepted"}}
        packages = {tool: {"release": "1.0.0", "archives": [
            {"name": f"{tool}-1.0.0-darwin-{arch}.tar.gz", "binarySha256": digest}
            for arch, digest in hashes.items()
        ]} for tool, hashes in self.policy["sha256"].items()}
        packet.add_signing_policy(manifest, darwin, packages)
        self.assertEqual(v.signing_policy(manifest), self.policy)
        for wrong in ({"signing": "Developer ID Application"}, {"notarization": {}},
                      dict(darwin, notarization={"status": "In Progress"})):
            with self.subTest(wrong=wrong), self.assertRaises(SystemExit):
                packet.add_signing_policy(manifest, wrong, packages)
        packages["irrresolve"]["archives"][0]["binarySha256"] = "c" * 64
        with self.assertRaisesRegex(SystemExit, "signed digest"):
            packet.add_signing_policy(manifest, darwin, packages)

    @patch.object(v, "digest", return_value="a" * 64)
    @patch.object(v, "output")
    def test_rejects_mismatches_before_ticket_lookup(self, output, digest):
        with self.assertRaisesRegex(SystemExit, "digest mismatch"):
            v.check_developer_id(self.binary, self.policy, "x86_64")
        output.assert_not_called()
        for field in ("Timestamp", "TeamIdentifier", "(runtime)"):
            output.return_value = self.details.replace(field, "")
            with self.subTest(field=field), self.assertRaises(SystemExit):
                v.check_developer_id(self.binary, self.policy, "aarch64")
        output.side_effect = [self.details, "<plist/>"]
        with self.assertRaisesRegex(SystemExit, "entitlements"):
            v.check_developer_id(self.binary, self.policy, "aarch64")

    @patch.object(v.time, "sleep")
    @patch.object(v, "digest", return_value="a" * 64)
    @patch.object(v, "output")
    def test_requires_online_developer_id_ticket(self, output, digest, sleep):
        failure = v.subprocess.CalledProcessError(1, "codesign")
        output.side_effect = [self.details, "", failure, failure, failure]
        with self.assertRaisesRegex(SystemExit, "notarization"):
            v.check_developer_id(self.binary, self.policy, "aarch64")
        self.assertEqual(sleep.call_count, 2)
        args = output.call_args.args
        self.assertIn("--check-notarization", args)
        requirement = args[-2]
        for part in ("anchor apple generic", "100.6.2.6", "100.6.1.13", "TEST123456",
                     'identifier "com.routeobjects.irrresolve"', "and notarized"):
            self.assertIn(part, requirement)

    @patch.dict(v.os.environ, DYLD_PRINT_LIBRARIES="1", DYLD_LIBRARY_PATH="/unexpected")
    @patch.object(v.subprocess, "run")
    @patch.object(v, "digest", return_value="a" * 64)
    @patch.object(v, "output")
    def test_signed_launch_is_clean_and_still_checks_weak_linkage(self, output, digest, launch):
        loads = ("path /usr/lib/swift (offset 12)\ncmd LC_LOAD_WEAK_DYLIB\n"
                 f"cmdsize 64\nname {v.SPAN_IMPORT} (offset 24)")
        output.side_effect = ["arm64", "", "platform MACOS\nminos 15.0\nsdk 26.5", loads,
                              "irrresolve:\n" + v.SPAN_IMPORT,
                              "(undefined) weak external _symbol (from libswiftCompatibilitySpan)",
                              self.details, "", ""]
        launch.return_value.stdout = "0.2.0\n"
        with patch("builtins.print"):
            v.check_binary(self.binary, "arm64", "0.2.0", v.UNBUNDLED, self.policy)
        self.assertIn(("nm", "-m", "-u", self.binary), [c.args for c in output.call_args_list])
        self.assertFalse(any(k.startswith("DYLD_") for k in launch.call_args.kwargs["env"]))


class RuntimePolicyTests(unittest.TestCase):
    def test_explicit_policy_or_legacy_digest(self):
        digest = "a" * 64
        bundled = {"name": v.SPAN, "sha256": digest}
        self.assertEqual(packet.runtime_policy(bundled), digest)
        self.assertEqual(packet.runtime_policy({"mode": v.UNBUNDLED}), v.UNBUNDLED)
        for invalid in ({}, {"mode": "other"}, {"name": v.SPAN}, dict(bundled, mode=v.UNBUNDLED)):
            with self.subTest(invalid=invalid), self.assertRaises(SystemExit):
                packet.runtime_policy(invalid)

    def test_archive_must_match_declared_layout(self):
        for bundled in (False, True):
            with self.subTest(bundled=bundled), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                archive = root / "fixture.tar.gz"
                names = ["irrresolve", "LICENSE", "THIRD_PARTY_NOTICES.txt"]
                if bundled:
                    names.append(v.SPAN)
                with tarfile.open(archive, "w:gz") as tar:
                    for name in names:
                        member = tarfile.TarInfo(name)
                        member.mode, member.size = 0o755, 1
                        tar.addfile(member, io.BytesIO(b"x"))
                args = (archive, v.digest(archive), "irrresolve", root / "out")
                with self.assertRaisesRegex(SystemExit, "unexpected or duplicate members"):
                    v.unpack(*args, not bundled)
                self.assertTrue(v.unpack(*args, bundled).is_file())

    def test_weak_command_and_symbols_are_both_required(self):
        loads = f"  cmd LC_LOAD_WEAK_DYLIB\n  cmdsize 64\n  name {v.SPAN_IMPORT} (offset 24)"
        weak = "(undefined) weak external _$ss10OutputSpanVMa (from libswiftCompatibilitySpan)"
        v.check_weak_span(loads, weak)
        for commands, imports in [(loads.replace("WEAK_", ""), weak), (loads, ""),
                                  (loads, weak + "\n" + weak.replace("weak ", ""))]:
            with self.subTest(commands=commands, imports=imports), self.assertRaises(SystemExit):
                v.check_weak_span(commands, imports)

    def test_trace_distinguishes_absent_system_and_bundled(self):
        lib = Path("/bundle") / v.SPAN
        miss = f'dyld[1]:   not found: "{v.SPAN_IMPORT}"'
        system = f'dyld[1]:   found: prebuilt-dylib-from-cache: (0x0008) "/usr/lib/swift/{v.SPAN_NAME}"'
        loaded = f"dyld[1]: <UUID> {lib}"
        self.assertEqual(v.span_location(miss, None), "absent")
        self.assertEqual(v.span_location(system, None), "system")
        self.assertEqual(v.span_location(loaded, lib), "bundled")
        for trace, path in [("", None), (miss, lib), (loaded, None), (system + "\n" + loaded, None),
                            (f'dyld[1]: find path "{v.SPAN_IMPORT}"', None)]:
            with self.subTest(trace=trace, path=path), self.assertRaises(SystemExit):
                v.span_location(trace, path)
