#!/usr/bin/env python3
"""Finish a local release by signing and verifying its two reviewed OCI manifests."""

import argparse
import getpass
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import urllib.request

import yaml

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "charts/portal-validator"
IMAGE_REPO = "docker.io/mohankrishna999/portal-validator"
CHART_REPO = "registry-1.docker.io/mohankrishna999/portal-validator-helm"
KEY_URL = "https://raw.githubusercontent.com/krishnamanaiducloud/portal-validator/main/cosign.pub"
PUBLIC = ROOT / "cosign.pub"
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def run(*args, **kwargs):
    return subprocess.check_output(args, **kwargs).strip()


def metadata():
    chart = yaml.safe_load((CHART / "Chart.yaml").read_bytes())
    values = yaml.safe_load((CHART / "values.yaml").read_bytes())
    ann = chart["annotations"]
    info = yaml.safe_load(ann["artifacthub.io/signKey"])
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-in", str(PUBLIC), "-outform", "DER"])
    fingerprint = hashlib.sha256(der).hexdigest().upper()
    require(info == {"url": KEY_URL, "fingerprint": fingerprint}, "Unexpected signing key metadata")
    require(chart["name"] == CHART_REPO.split("/")[-1], "Chart name mismatch")
    require(chart["maintainers"] and (CHART / "README.md").stat().st_size, "Missing chart documentation")
    require(ann["artifacthub.io/license"] and ann["artifacthub.io/category"], "Missing catalog metadata")
    image = values["image"]
    version = str(chart["version"])
    tag = str(image.get("tag") or chart["appVersion"])
    ref = IMAGE_REPO + ":" + tag
    if image.get("digest"):
        ref += "@" + image["digest"]
    images = yaml.safe_load(ann["artifacthub.io/images"])
    require(image["repository"] == IMAGE_REPO and ref in [i["image"] for i in images],
            "Production image differs from Artifact Hub annotation")
    return version, str(chart["appVersion"]), tag, image.get("digest")


def check_release(version, image_digest, chart_digest):
    require(all(DIGEST.fullmatch(d) for d in (image_digest, chart_digest)), "Expected two sha256 digests")
    chart_version, app, tag, pin = metadata()
    require(version == chart_version and app == tag and (chart_version == app or (chart_version, app) == ("1.13.17", "1.13.15.6-patched") and bool(pin)), "Align chart, appVersion and production tag before release")
    require(not pin or pin == image_digest, "Unexpected pinned image")
    require(IMAGE_REPO.removeprefix("docker.io/") != CHART_REPO.removeprefix("registry-1.docker.io/"),
            "Image and chart tags would collide")
    with urllib.request.urlopen(KEY_URL, timeout=20) as response:
        require(response.read(8192).strip() == PUBLIC.read_bytes().strip(), "Public signing key mismatch")


def validate_registry_tags(version, image_digest, chart_digest):
    check_release(version, image_digest, chart_digest)
    for repository, digest in ((IMAGE_REPO, image_digest), (CHART_REPO, chart_digest)):
        actual = run("oras", "resolve", repository + ":" + (metadata()[2] if repository == IMAGE_REPO else version)).decode()
        require(actual == digest, f"Tag digest mismatch for {repository}")


def validate(version, image_digest, chart_digest):
    validate_registry_tags(version, image_digest, chart_digest)
    manifest = json.loads(run("oras", "manifest", "fetch", CHART_REPO + "@" + chart_digest))
    layers = [v for v in manifest["layers"] if v["mediaType"] == "application/vnd.cncf.helm.chart.content.v1.tar+gzip"]
    require(len(layers) == 1, "Expected one Helm chart layer")
    raw = subprocess.check_output(["oras", "blob", "fetch", "--output", "-",
                                   CHART_REPO + "@" + layers[0]["digest"]])
    require("sha256:" + hashlib.sha256(raw).hexdigest() == layers[0]["digest"], "Chart layer digest mismatch")
    name = CHART_REPO.split("/")[-1]
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        for filename in ("Chart.yaml", "values.yaml"):
            packed = yaml.safe_load(archive.extractfile(name + "/" + filename))
            source = yaml.safe_load((CHART / filename).read_bytes())
            if filename == "Chart.yaml":
                # Helm replaces line breaks in the chart description with spaces.
                source["description"] = source["description"].replace("\n", " ")
            require(packed == source, "Packaged " + filename + " differs")


def unlock():
    require(os.environ.get("COSIGN_KEY"), "Set COSIGN_KEY to the local encrypted key path")
    key = Path(os.environ["COSIGN_KEY"]).expanduser().resolve(strict=True)
    require(not key.is_relative_to(ROOT) and not key.stat().st_mode & 0o077, "Use a private key outside Git with mode 0600")
    require(sys.stdin.isatty(), "Use an interactive terminal to unlock the key")
    password = getpass.getpass("Local Cosign key password: ")
    require(password, "Empty password refused")
    env = dict(os.environ, COSIGN_PASSWORD=password)
    derived = run("cosign", "public-key", "--key", str(key), env=env)
    require(derived == PUBLIC.read_bytes().strip(), "Wrong release key")
    return key, env


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-metadata", action="store_true")
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--preflight", action="store_true", help="Check release inputs before upload")
    parser.add_argument("release", nargs="*", metavar="VERSION_OR_DIGEST")
    args = parser.parse_args()
    require(sum([args.preflight, args.verify_only, args.check_metadata]) <= 1, "Select one mode")
    if args.check_metadata:
        require(not args.release and not args.verify_only, "Metadata check takes no release arguments")
        metadata()
        return
    require(len(args.release) == 3, "Expected VERSION IMAGE_MANIFEST_DIGEST CHART_MANIFEST_DIGEST")
    version, image, chart = args.release
    if args.preflight:
        check_release(version, image, chart)
    else:
        validate(version, image, chart)
    if not args.verify_only:
        key, env = unlock()
    if args.preflight:
        return
    for repo, digest in ((IMAGE_REPO, image), (CHART_REPO, chart)):
        target = repo + "@" + digest
        if not args.verify_only:
            subprocess.run(["cosign", "sign", "--yes", "--key", str(key),
                            "--new-bundle-format=false", "--use-signing-config=false",
                            "--registry-referrers-mode=legacy", target], check=True, env=env)
        tag = repo + ":" + digest.replace(":", "-") + ".sig"
        run("oras", "resolve", tag)
        result = json.loads(run("cosign", "verify", "--new-bundle-format=false", "--key", str(PUBLIC), target))
        require(any(v["critical"]["image"]["docker-manifest-digest"] == digest for v in result),
                "No verified signature for the reviewed digest")
        require(run("oras", "resolve", repo + ":" + (metadata()[2] if repo == IMAGE_REPO else version)).decode() == digest, "Tag changed during signing")
        print("Verified", target)


if __name__ == "__main__":
    main()
