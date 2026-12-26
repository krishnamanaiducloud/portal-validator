"""Sign and verify raw, local OCI manifests and BuildKit evidence without network access."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def openssl(*args: object) -> bytes:
    return subprocess.run(["openssl", *map(str, args)], capture_output=True, check=True).stdout


def _record(path: Path, root: Path) -> dict:
    return {"name": path.relative_to(root).as_posix(), "digest": {"sha256": sha256(path)}}


def statement(root: Path, variant: str) -> dict:
    folder = root / variant
    manifest = folder / "manifest.json"
    meta = json.loads((folder / "metadata.json").read_bytes())
    digest = "sha256:" + sha256(manifest)
    if meta["containerimage.digest"] != digest or (folder / "image-id.txt").read_text().split()[0] != digest:
        raise ValueError("OCI digest does not match the build receipt")
    image = json.loads(manifest.read_bytes())
    if image.get("schemaVersion") != 2 or not image.get("layers") or not image.get("config", {}).get("digest"):
        raise ValueError("Expected a single-platform OCI image manifest")
    predicate = meta["buildx.build.provenance"]
    if not predicate.get("materials") or not predicate.get("buildType"):
        raise ValueError("Missing BuildKit provenance")
    # Preserve the original local provenance. The signed subjects also identify
    # the source snapshot and SBOM, even for an uncommitted development build.
    subjects = [manifest, root / "source-hashes.json", folder / "metadata.json", folder / "inventory.cdx.json"]
    for optional in ("build-inputs.json", "counts.json"):
        if (folder / optional).is_file():
            subjects.append(folder / optional)
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [_record(path, root) for path in subjects],
        "predicateType": "https://slsa.dev/provenance/v0.2",
        "predicate": predicate,
    }


def sign(root: Path, variants: list[str]) -> str:
    public = root / "local-signing.pub"
    if public.exists():
        raise ValueError("Use a new release directory for a new signing identity")
    statements = {variant: statement(root, variant) for variant in variants}
    with tempfile.TemporaryDirectory(prefix="pv-local-sign-") as scratch:
        private = Path(scratch) / "local.key"
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", private)
        openssl("pkey", "-in", private, "-pubout", "-out", public)
        for variant, evidence in statements.items():
            folder = root / variant
            (folder / "provenance.json").write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
            for name in ("manifest.json", "provenance.json"):
                openssl("dgst", "-sha256", "-sign", private, "-out", folder / (name + ".sig"), folder / name)
    return sha256(public)


def verify(root: Path, variants: list[str], fingerprint: str) -> None:
    public = root / "local-signing.pub"
    if sha256(public) != fingerprint:
        raise ValueError("Unexpected local test identity")
    for variant in variants:
        folder = root / variant
        for name in ("manifest.json", "provenance.json"):
            openssl("dgst", "-sha256", "-verify", public, "-signature", folder / (name + ".sig"), folder / name)
        if json.loads((folder / "provenance.json").read_bytes()) != statement(root, variant):
            raise ValueError("Release evidence changed after signing")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--variants", choices=["prod", "debug"], nargs="+", default=["prod", "debug"])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--sign", action="store_true", help="Create and discard a one-use local test key")
    mode.add_argument("--verify", metavar="PUBLIC_PEM_SHA256", help="Check against a separately recorded fingerprint")
    args = parser.parse_args()
    fingerprint = sign(args.directory, args.variants) if args.sign else args.verify
    verify(args.directory, args.variants, fingerprint)
    print(json.dumps({"local_public_pem_sha256": fingerprint, "verified": args.variants, "external_trust": False}))


if __name__ == "__main__":
    main()
