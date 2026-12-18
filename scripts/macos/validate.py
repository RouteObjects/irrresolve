#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check existing IRR tool archives, never build or alter the candidates."""

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path


TOOLS = ("irrresolve", "prefixlist", "aspathfilter")
SPAN = "lib/libswiftCompatibilitySpan.dylib"
SPAN_NAME = Path(SPAN).name
SPAN_IMPORT = "@rpath/" + SPAN_NAME
UNBUNDLED = "weak-unbundled"


def require(ok, what):
    if not ok:
        raise SystemExit("FAIL: " + what)


def output(*args, **options):
    return subprocess.check_output(args, text=True, timeout=30, **options).strip()


def check_host(cpu):
    os_version = output("sw_vers", "-productVersion")
    # CHANGE: Intel may not expose proc_translated. Reject an actual Rosetta
    # process, or any mismatch with the independently selected Actions runner.
    translated = output("sysctl", "-in", "sysctl.proc_translated")
    print(f"macOS {os_version}; hardware {output('uname', '-m')}; Python {platform.machine()}; "
          f"translated={translated or 'unavailable'}", flush=True)
    require(os_version.startswith("15."), "not a macOS 15 runner")
    require(platform.machine() == output("uname", "-m") == cpu, "wrong host architecture")
    require(translated in ("", "0"), "translated process")
    require(os.environ.get("RUNNER_ARCH") == {"arm64": "ARM64", "x86_64": "X64"}[cpu],
            "unexpected runner architecture")
    return os_version


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def unpack(archive, sha256, tool, target, bundled):
    require(digest(archive) == sha256, f"checksum mismatch: {archive.name}")
    expected = {tool, "LICENSE", "THIRD_PARTY_NOTICES.txt"}
    if tool == "irrresolve" and bundled:
        expected.add(SPAN)
    # CHANGE: Never let tar choose output paths, create links or replace existing files.
    with tarfile.open(archive, "r:gz") as package:
        members = package.getmembers()
        require(len(members) == len(expected) and set(package.getnames()) == expected,
                f"unexpected or duplicate members in {archive.name}")
        for member in members:
            require(member.isfile() and 0 < member.size <= 128 * 1024**2, "invalid archive member")
            require(not member.mode & 0o7022, "unsafe file permissions")
            path = target / member.name
            path.parent.mkdir(parents=True, exist_ok=True)
            with package.extractfile(member) as source, path.open("xb") as destination:
                destination.write(source.read())
            path.chmod(member.mode & 0o777)
    binary = target / tool
    require(os.access(binary, os.X_OK), "binary is not executable")
    return binary


def check_weak_span(loads, symbols):
    # CHANGE: A successful launch on a newer OS can hide a required import.
    # Check both the Mach-O load command and each imported symbol.
    commands = re.findall(r"\bcmd (\w+)\s+cmdsize \d+\s+name " + re.escape(SPAN_IMPORT)
                          + r" \(offset \d+\)", loads)
    require(commands == ["LC_LOAD_WEAK_DYLIB"], "expected exactly one weak Span load command")
    imports = [line for line in symbols.splitlines() if "(from libswiftCompatibilitySpan)" in line]
    require(imports and all("weak external" in line for line in imports), "expected weak Span imports")


def span_location(trace, bundled_path):
    # CHANGE: dyld's 'not found:' is evidence of an absent weak dependency,
    # not a cache hit. An empty trace or a search attempt alone proves neither.
    paths = set()
    missing = False
    for line in trace.splitlines():
        if line.endswith(f'not found: "{SPAN_IMPORT}"'):
            missing = True
        elif line.rstrip('"').endswith("/" + SPAN_NAME):
            if "> /" in line:
                paths.add(line.split("> ", 1)[1])
            elif " found:" in line and "not found:" not in line:
                paths.add(line.rstrip('"').rsplit('"', 1)[-1])
    if not paths:
        require(bundled_path is None and missing, "no conclusive Span trace")
        return "absent"
    if paths == {"/usr/lib/swift/" + SPAN_NAME}:
        return "system"
    require(bundled_path is not None and paths <= {str(bundled_path), str(bundled_path.resolve())},
            "unexpected Swift runtime path")
    return "bundled"


def signing_policy(manifest):
    # CHANGE: Only legacy rehearsal packets may omit this policy. A malformed
    # policy must not silently select the weaker ad hoc validation path.
    if "developerID" not in manifest:
        return None
    policy = manifest["developerID"]
    require(manifest["runtime"] == UNBUNDLED and isinstance(policy, dict)
            and isinstance(policy.get("teamID"), str) and re.fullmatch("[A-Z0-9]{10}", policy["teamID"])
            and policy.get("identifiers") == {tool: f"com.routeobjects.{tool}" for tool in TOOLS},
            "invalid Developer ID policy")
    hashes = policy.get("sha256")
    require(isinstance(hashes, dict) and hashes.keys() == set(TOOLS), "missing signed binary hashes")
    for pair in hashes.values():
        require(isinstance(pair, dict) and pair.keys() == {"aarch64", "x86_64"}
                and all(isinstance(h, str) and re.fullmatch("[0-9a-f]{64}", h) for h in pair.values()),
                "invalid signed binary hashes")
    return policy


def check_developer_id(binary, policy, suffix):
    team = policy["teamID"]
    identifier = policy["identifiers"][binary.name]
    expected = policy["sha256"][binary.name][suffix]
    require(digest(binary) == expected, f"signed executable digest mismatch: {binary.name}")
    details = output("codesign", "--display", "--verbose=4", binary, stderr=subprocess.STDOUT)
    require(f"TeamIdentifier={team}" in details.splitlines(), "unexpected signing team")
    require(re.search(r"^Timestamp=\S", details, re.M), "missing secure timestamp")
    require(re.search(r"^CodeDirectory .*flags=0x10000\(runtime\)", details, re.M),
            "expected hardened runtime")
    require(not output("codesign", "--display", "--entitlements", "-", binary, stderr=subprocess.DEVNULL),
            "unexpected entitlements")

    # CHANGE: Check the Developer ID intermediate and Application leaf, not
    # just the displayed authority name. Standalone tools need online tickets.
    requirement = ('anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists '
                   'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists '
                   f'and certificate leaf[subject.OU] = "{team}" and identifier "{identifier}" '
                   'and notarized')
    for attempt in range(3):
        try:
            output("codesign", "--verify", "--strict", "--check-notarization", "-R=" + requirement, binary)
            break
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            require(attempt < 2, f"Developer ID or notarization check failed: {binary.name}")
            time.sleep(5)
    print(f"{binary.name} sha256={expected} Developer ID Application, hardened runtime, notarized")


def check_binary(binary, cpu, version, runtime, signing=None):
    require(output("lipo", "-archs", binary) == cpu, "wrong or non-thin binary")
    output("codesign", "--verify", "--strict", binary)
    build = output("xcrun", "vtool", "-show-build", binary)
    require(re.search(r"\bplatform\s+MACOS\b", build) and
            re.search(r"\bminos\s+15\.0(?:\.0)?\s", build), "unexpected deployment target")
    loads = output("otool", "-l", binary)
    rpaths = re.findall(r"^\s*path (.+) \(offset \d+\)", loads, re.M)
    resolver = binary.name == "irrresolve"
    bundled = resolver and runtime != UNBUNDLED
    expected = ["/usr/lib/swift"] + (["@executable_path/lib"] if bundled else [])
    require(rpaths == expected, f"unexpected rpaths: {rpaths}")
    deps = [line.strip().split(" (compatibility")[0]
            for line in output("otool", "-L", binary).splitlines()[1:]]
    for dep in deps:
        require(dep.startswith(("/usr/lib/", "/System/Library/")) or
                (resolver and dep == SPAN_IMPORT),
                f"unexpected library: {dep}")
    lib = binary.parent / SPAN if bundled else None
    if resolver:
        require(SPAN_IMPORT in deps, "missing compatibility runtime reference")
    if bundled:
        require(digest(lib) == runtime, "unexpected compatibility library")
        output("lipo", lib, "-verify_arch", cpu)
        output("codesign", "--verify", "--strict", "-R=anchor apple", lib)
    elif resolver:
        check_weak_span(loads, output("nm", "-m", "-u", binary))

    # CHANGE: Hardened code must launch without DYLD_* exceptions. Keep the
    # trace mandatory for ad hoc rehearsals; signed tests prove native launch
    # and weak linkage, not which image the loader selected.
    env = {k: v for k, v in os.environ.items() if not k.startswith("DYLD_")}
    if signing is not None:
        check_developer_id(binary, signing, "aarch64" if cpu == "arm64" else cpu)
    else:
        env["DYLD_PRINT_LIBRARIES"] = "1"
        env["DYLD_PRINT_SEARCHING"] = "1"
    trace = subprocess.run([binary, "--version"], env=env, capture_output=True, text=True,
                           check=True, timeout=20)
    require(trace.stdout == version + "\n", "unexpected version")
    if resolver and signing is not None:
        print(f"irrresolve policy={UNBUNDLED} (static linkage checks; no dyld trace)")
    elif resolver:
        location = span_location(trace.stderr, lib)
        policy = "bundled (Apple signature verified)" if bundled else UNBUNDLED
        print(f"irrresolve sha256={digest(binary)} policy={policy} {SPAN_NAME}={location}")
    print(f"PASS {binary.name} {version} {cpu}: signature, linkage, deployment target 15.0")


def exercise(root, bin_dir):
    scripts = root / "irrresolve/scripts"
    fixtures = root / "irrresolve/Tests/Fixtures"
    resolver = bin_dir / "irrresolve"
    commands = [
        [root / "test-binary-samples.py", bin_dir],
        [scripts / "test-as-lab.py", resolver],
        [scripts / "test-rs-lab.py", resolver],
        [root / "prefixlist/scripts/test-rs-lab-pipeline.py", resolver, bin_dir / "prefixlist",
         "--fixture", fixtures / "RS-LAB"],
        [root / "aspathfilter/scripts/test-as-lab-pipeline.py", resolver, bin_dir / "aspathfilter",
         "--fixture", fixtures / "AS-LAB"],
    ]
    env = {k: v for k, v in os.environ.items() if not k.startswith("DYLD_")}
    for command in commands:
        subprocess.run([sys.executable, "-B", *command], env=env, check=True, timeout=90)


def validate(root, cpu, target):
    manifest = json.loads((root / "candidates.json").read_text())
    signing = signing_policy(manifest)
    runtime = manifest["runtime"]
    require(runtime == UNBUNDLED or re.fullmatch("[0-9a-f]{64}", runtime), "invalid runtime policy")
    suffix = "aarch64" if cpu == "arm64" else cpu
    bin_dir = target / "bin"
    bin_dir.mkdir()
    for tool in TOOLS:
        item = manifest["packages"][tool]
        version = item["version"]
        require(re.fullmatch(r"\d+\.\d+\.\d+", version), "invalid version")
        name = f"{tool}-{version}-darwin-{suffix}.tar.gz"
        sha256 = item["sha256"][suffix]
        print(f"Checking {name} sha256={sha256} commit={item['commit']}", flush=True)
        binary = unpack(root / name, sha256, tool, target / tool, runtime != UNBUNDLED)
        check_binary(binary, cpu, version, runtime, signing)
        (bin_dir / tool).symlink_to(binary)
    exercise(root, bin_dir)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("cpu", choices=("arm64", "x86_64"))
    args = parser.parse_args()
    os_version = check_host(args.cpu)
    with tempfile.TemporaryDirectory() as tmp:
        validate(args.inputs.resolve(), args.cpu, Path(tmp).resolve())
    result = f"PASS: macOS {os_version} {args.cpu} — three archives, samples and AS-LAB/RS-LAB"
    print(result)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            print(result, file=summary)
