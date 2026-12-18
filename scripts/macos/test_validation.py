# SPDX-License-Identifier: Apache-2.0
"""Portable regression tests for the macOS-only validation workflow."""

import io
import tarfile
import tempfile
import unittest
from pathlib import Path

import packet
import validate as v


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
