#!/usr/bin/env python3
"""Generate a zero-dependency CycloneDX 1.5 SBOM for nibblx-tactical-node."""

import datetime
import hashlib
import json
import os
import subprocess
import sys


def cmd_version(args):
    try:
        out = subprocess.check_output(args, stderr=subprocess.STDOUT, text=True)
        return out.splitlines()[0].strip()
    except Exception:
        return "unknown"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out_path = os.path.join(root, "docs", "sbom-cyclonedx.json")
    skip_dirs = {"build", "target", ".git", "__pycache__"}

    modules = {
        "core-crypto": "Zero-dep C++20 FIPS-203 ML-KEM-1024 + FIPS-202 SHA3 + NIBBLX-512 SIV AEAD",
        "core-pir-search": "Zero-dep C++20 2-Shard Information-Theoretic XOR PIR + SQ8 Search",
        "core-ternary-ai": "Zero-dep C++20 1.58-Bit Bit-Packed Ternary Edge-AI Engine",
        "core-vm-fabric": "Zero-dep C++20 FaultPlane 3-Tier Memory Fabric + Live QEMU Bridge",
        "tacticald": "Zero-dep std-only Rust Control Plane Daemon",
    }

    components = []
    source_files = []
    for mod, desc in modules.items():
        mod_dir = os.path.join(root, mod)
        mod_hasher = hashlib.sha256()
        file_count = 0
        for dirpath, dirnames, filenames in os.walk(mod_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
            for fn in sorted(filenames):
                if fn.endswith((".o", ".a", ".tier", ".log")):
                    continue
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, root)
                digest = sha256_file(full)
                mod_hasher.update((rel + ":" + digest + "\n").encode("utf-8"))
                source_files.append({"path": rel, "sha256": digest})
                file_count += 1
        components.append({
            "type": "library" if mod != "tacticald" else "application",
            "bom-ref": f"pkg:nibblx/{mod}@1.3.1",
            "name": mod,
            "version": "1.3.1",
            "supplier": {"name": "NIBBLX (India)"},
            "licenses": [{"license": {"id": "LicenseRef-NIBBLX-Evaluation-1.0"}}],
            "description": desc,
            "hashes": [{"alg": "SHA-256", "content": mod_hasher.hexdigest()}],
            "properties": [
                {"name": "nibblx:external_dependencies", "value": "0"},
                {"name": "nibblx:source_files_count", "value": str(file_count)},
            ],
        })

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {
                "type": "application",
                "bom-ref": "pkg:nibblx/nibblx-tactical-node@1.3.1",
                "name": "nibblx-tactical-node",
                "version": "1.3.1",
                "supplier": {"name": "NIBBLX (India)"},
                "licenses": [{"license": {"id": "LicenseRef-NIBBLX-Evaluation-1.0"}}],
            },
            "properties": [
                {"name": "nibblx:third_party_crates", "value": "0"},
                {"name": "nibblx:third_party_c_libs", "value": "0"},
                {"name": "nibblx:air_gapped_cdn_assets", "value": "0"},
                {"name": "toolchain:g++", "value": cmd_version(["g++", "--version"])},
                {"name": "toolchain:rustc", "value": cmd_version(["rustc", "--version"])},
            ],
        },
        "components": components,
        "dependencies": [
            {
                "ref": "pkg:nibblx/tacticald@1.3.1",
                "dependsOn": [
                    "pkg:nibblx/core-crypto@1.3.1",
                    "pkg:nibblx/core-pir-search@1.3.1",
                    "pkg:nibblx/core-ternary-ai@1.3.1",
                    "pkg:nibblx/core-vm-fabric@1.3.1",
                ],
            }
        ],
        "properties": [
            {"name": "nibblx:audited_source_files", "value": str(len(source_files))},
        ],
    }

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2)
        f.write("\n")
    print(f"[SBOM] Generated CycloneDX 1.5 SBOM -> {out_path} ({len(components)} internal components, 0 third-party deps, {len(source_files)} files hashed)")


if __name__ == "__main__":
    main()
