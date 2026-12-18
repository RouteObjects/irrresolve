#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline input preparation and runner-side decryption. No upload or build.

Local: packet.py prepare WORKSPACE DRY_RUN_DIRECTORY OUTPUT.zip
Use a private output path outside all repositories. The dry run must include
manifest.json and per-tool SHA256SUMS. The workspace contains the three tool
checkouts plus the matching offline sample suite in Runbooks/irrresolve.
Refresh the sample suite's expected versions when changing the release set.
For a resolver with only a weak Span import, set darwin.irrresolveRuntime
to {"mode": "weak-unbundled"} instead of the bundled library's name and SHA-256.
For distribution validation, use the notarized manifest from the local signing
runbook. Only its public verification policy goes into the authenticated packet.

Future dispatch requires a separately approved, GPG-symmetric encrypted copy
of this ZIP in the host repository and a one-run 64-character random hex key
under MACOS_KEY_<ZIP SHA256> in the main-only macos-archive-validation
environment. Supply only the ciphertext blob ID and the ZIP SHA-256 to
Actions. Remove the temporary key after both jobs. Never commit plaintext,
a passphrase or a credential. The decrypted packet contains executable tests:
only authorize the digest of a locally reviewed packet.
"""

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path


SUITES = {
    "irrresolve": ["scripts/irrd_lab.py", "scripts/test-as-lab.py", "scripts/test-rs-lab.py",
                   "Tests/Fixtures/AS-LAB/LABA.rpsl", "Tests/Fixtures/AS-LAB/asns.txt",
                   "Tests/Fixtures/RS-LAB/LABA.rpsl",
                   *[f"Tests/Fixtures/RS-LAB/expected/ipv{f}.{ext}"
                     for f in (4, 6) for ext in ("txt", "json")]],
    "aspathfilter": ["scripts/test-as-lab-pipeline.py"],
    "prefixlist": ["scripts/test-rs-lab-pipeline.py"],
}
LAB = "lab/bgp/junos-2026-12-17"


def require(ok, reason):
    if not ok:
        raise SystemExit("FAIL: " + reason)


def runtime_policy(runtime):
    # CHANGE: Bind the packaging decision to the authenticated packet. A missing
    # checksum must never turn a bundled build into an unbundled one.
    if runtime == {"mode": "weak-unbundled"}:
        return runtime["mode"]
    require(isinstance(runtime, dict) and "mode" not in runtime
            and runtime.get("name") == "lib/libswiftCompatibilitySpan.dylib"
            and re.fullmatch("[0-9a-f]{64}", runtime.get("sha256", "")),
            "invalid resolver runtime policy")
    return runtime["sha256"]


def add_signing_policy(data, darwin, packages):
    # CHANGE: Bind signed checks to the accepted executable bytes, not an
    # independently selectable Actions input. No signing credentials leave the Mac.
    if "developerID" not in darwin:
        require("notarization" not in darwin and darwin.get("signing") != "Developer ID Application",
                "missing Developer ID policy")
        return
    policy = darwin["developerID"]
    require(darwin.get("notarization", {}).get("status") == "Accepted"
            and data["runtime"] == "weak-unbundled" and isinstance(policy, dict)
            and set(policy) == {"teamID", "identifiers", "sha256"},
            "expected accepted Developer ID manifest")
    for tool, item in packages.items():
        for arch in ("x86_64", "aarch64"):
            name = f"{tool}-{item['release']}-darwin-{arch}.tar.gz"
            record, = [entry for entry in item["archives"] if entry["name"] == name]
            require(record["binarySha256"] == policy["sha256"][tool][arch], "signed digest: " + name)
    data["developerID"] = policy


def prepare(workspace, bundle, destination):
    runbook = workspace / "Runbooks/irrresolve"
    manifest = json.loads((bundle / "manifest.json").read_text())
    packages = {p["name"]: p for p in manifest["packages"]}
    require(packages.keys() == SUITES.keys(), "unexpected package list")
    data = {"runtime": runtime_policy(manifest["darwin"]["irrresolveRuntime"]), "packages": {}}
    add_signing_policy(data, manifest["darwin"], packages)
    files = {}
    for tool, paths in SUITES.items():
        item = packages[tool]
        tag = item["release"]
        ref = "refs/tags/" + tag
        git = ["git", "-C", str(workspace / tool)]
        subprocess.run([*git, "verify-tag", ref], check=True)
        ids = subprocess.check_output([*git, "rev-parse", ref, ref + "^{commit}"], text=True)
        require(ids.splitlines() == [item["tagObject"], item["tagCommit"]], "tag mismatch: " + tool)
        for path in paths:
            files[f"{tool}/{path}"] = subprocess.check_output([*git, "show", item["tagCommit"] + ":" + path])
        checksums = (bundle / tool / "SHA256SUMS").read_text().splitlines()
        hashes = {}
        for arch in ("x86_64", "aarch64"):
            name = f"{tool}-{tag}-darwin-{arch}.tar.gz"
            record, = [entry for entry in item["archives"] if entry["name"] == name]
            files[name] = (bundle / tool / name).read_bytes()
            digest = hashlib.sha256(files[name]).hexdigest()
            require(digest == record["sha256"] and f"{digest}  {name}" in checksums, "checksum: " + name)
            hashes[arch] = digest
        data["packages"][tool] = {"version": tag, "commit": item["tagCommit"], "sha256": hashes}

    # CHANGE: Send only the fixture definitions, never the rest of the lab report.
    files["test-binary-samples.py"] = (runbook / "test-binary-samples.py").read_bytes()
    source = runbook / LAB
    checksums = (source / "SHA256SUMS").read_text().splitlines()
    for path in ["junos-bgp-evidence.json", "fixtures/AS-LAB/expected/asns.txt",
                 *[f"fixtures/{lab}-LAB/expected/ipv{f}.txt" for lab in ("AS", "RS") for f in (4, 6)]]:
        content = (source / path).read_bytes()
        require(f"{hashlib.sha256(content).hexdigest()}  {path}" in checksums, "fixture: " + path)
        if path.endswith(".json"):
            content = json.dumps({"definitions": json.loads(content)["definitions"]}).encode()
        files[f"{LAB}/{path}"] = content
    files["candidates.json"] = json.dumps(data, indent=2, sort_keys=True).encode()

    # CHANGE: Fixed member timestamps make the same input set independently reproducible.
    with destination.open("xb") as stream, zipfile.ZipFile(stream, "w") as packet:
        for name, content in sorted(files.items()):
            packet.writestr(zipfile.ZipInfo(name), content)
    print(f"Inputs SHA-256: {hashlib.sha256(destination.read_bytes()).hexdigest()}")


def restore(encrypted, destination):
    key = os.environ.pop("PACKET_KEY", "").encode()
    require(re.fullmatch(b"[0-9a-f]{64}", key), "missing or invalid staging key")
    # CHANGE: Keep the key off the command line and out of the agent's cache.
    with tempfile.TemporaryDirectory(dir="/tmp") as keyring:
        data = subprocess.check_output([
            "gpg", "--no-options", "--homedir", keyring, "--batch", "--quiet",
            "--no-symkey-cache", "--pinentry-mode", "loopback", "--passphrase-fd", "0",
            "--max-output", str(128 * 1024**2), "--output", "-", "--decrypt", str(encrypted),
        ], input=key + b"\n", timeout=60)
    require(hashlib.sha256(data).hexdigest() == os.environ["PACKET_SHA256"], "wrong input packet")
    destination.mkdir(mode=0o700)
    with zipfile.ZipFile(io.BytesIO(data)) as packet:
        for item in packet.infolist():
            relative = Path(item.filename)
            require(not relative.is_absolute() and ".." not in relative.parts
                    and item.compress_type == zipfile.ZIP_STORED, "invalid packet entry")
            path = destination / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as handle:
                handle.write(packet.read(item))


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    actions = parser.add_subparsers(dest="action", required=True)
    local = actions.add_parser("prepare")
    local.add_argument("workspace", type=Path)
    local.add_argument("bundle", type=Path)
    local.add_argument("destination", type=Path)
    runner = actions.add_parser("restore")
    runner.add_argument("encrypted", type=Path)
    runner.add_argument("destination", type=Path)
    args = parser.parse_args()
    if args.action == "prepare":
        prepare(args.workspace, args.bundle, args.destination)
    else:
        restore(args.encrypted, args.destination)
