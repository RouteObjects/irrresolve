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
from pathlib import Path


TOOLS = ("irrresolve", "prefixlist", "aspathfilter")
SPAN = "lib/libswiftCompatibilitySpan.dylib"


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


def unpack(archive, sha256, tool, target):
    require(digest(archive) == sha256, f"checksum mismatch: {archive.name}")
    expected = {tool, "LICENSE", "THIRD_PARTY_NOTICES.txt"}
    if tool == "irrresolve":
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


def check_binary(binary, cpu, version, runtime_hash):
    require(output("lipo", "-archs", binary) == cpu, "wrong or non-thin binary")
    output("codesign", "--verify", "--strict", binary)
    build = output("xcrun", "vtool", "-show-build", binary)
    require(re.search(r"\bplatform\s+MACOS\b", build) and
            re.search(r"\bminos\s+15\.0(?:\.0)?\s", build), "unexpected deployment target")
    loads = output("otool", "-l", binary)
    rpaths = re.findall(r"^\s*path (.+) \(offset \d+\)", loads, re.M)
    resolver = binary.name == "irrresolve"
    expected = ["/usr/lib/swift"] + (["@executable_path/lib"] if resolver else [])
    require(rpaths == expected, f"unexpected rpaths: {rpaths}")
    deps = [line.strip().split(" (compatibility")[0]
            for line in output("otool", "-L", binary).splitlines()[1:]]
    for dep in deps:
        require(dep.startswith(("/usr/lib/", "/System/Library/")) or
                (resolver and dep == "@rpath/libswiftCompatibilitySpan.dylib"),
                f"unexpected library: {dep}")
    if resolver:
        lib = binary.parent / SPAN
        require("@rpath/" + lib.name in deps, "missing compatibility runtime reference")
        require(digest(lib) == runtime_hash, "unexpected compatibility library")
        output("lipo", lib, "-verify_arch", cpu)
        output("codesign", "--verify", "--strict", "-R=anchor apple", lib)

    # CHANGE: Trace the unmodified executable. Never inject Xcode's Swift libraries.
    env = {k: v for k, v in os.environ.items() if not k.startswith("DYLD_")}
    env["DYLD_PRINT_LIBRARIES"] = "1"
    env["DYLD_PRINT_SEARCHING"] = "1"
    trace = subprocess.run([binary, "--version"], env=env, capture_output=True, text=True,
                           check=True, timeout=20)
    require(trace.stdout == version + "\n", "unexpected version")
    if resolver:
        # CHANGE: A shared cache hit may appear only as a successful search.
        paths = [line.rstrip('"') for line in trace.stderr.splitlines()
                 if ("found:" in line or "> /" in line) and line.rstrip('"').endswith("/" + lib.name)]
        require(paths, "no compatibility library in dyld trace")
        if all(p.endswith("/usr/lib/swift/" + lib.name) for p in paths):
            location = "system"
        else:
            require(all(p.endswith(str(lib.resolve())) or p.endswith(str(lib)) for p in paths),
                    "unexpected Swift runtime path")
            location = "bundled"
        print(f"irrresolve loaded {location} {lib.name} (Apple signature verified)")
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
    for command in commands:
        subprocess.run([sys.executable, "-B", *command], check=True, timeout=90)


def validate(root, cpu, target):
    manifest = json.loads((root / "candidates.json").read_text())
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
        binary = unpack(root / name, sha256, tool, target / tool)
        check_binary(binary, cpu, version, manifest["runtime"])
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
