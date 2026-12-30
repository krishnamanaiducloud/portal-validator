"""Offline tests for the local signing gate. No registry or private key access."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("sign_release", Path(__file__).with_name("sign_release.py"))
sign = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sign)

DIGEST = "sha256:" + "1" * 64
OTHER = "sha256:" + "2" * 64


class SigningChecks(unittest.TestCase):
    def test_chart_metadata(self):
        sign.metadata()

    def test_separate_registry_tags(self):
        chart, app, tag, pin = sign.metadata()
        self.assertEqual(app, tag)
        image_digest = pin or DIGEST
        with patch.object(sign.urllib.request, "urlopen") as public, patch.object(
            sign, "run", side_effect=[image_digest.encode(), OTHER.encode()]
        ) as resolve:
            public.return_value.__enter__.return_value.read.return_value = sign.PUBLIC.read_bytes()
            sign.validate_registry_tags(chart, image_digest, OTHER)
        self.assertEqual(resolve.call_args_list[0].args[-1], sign.IMAGE_REPO + ":" + tag)
        self.assertEqual(resolve.call_args_list[1].args[-1], sign.CHART_REPO + ":" + chart)

    def test_missing_digest(self):
        with self.assertRaisesRegex(SystemExit, "sha256"):
            sign.check_release("1.0.0", "latest", OTHER)

    def test_version_drift(self):
        with self.assertRaisesRegex(SystemExit, "Align"):
            sign.check_release("0.0.0-mismatch", DIGEST, OTHER)

    def test_wrong_registry_digest(self):
        with patch.object(sign, "check_release"), patch.object(sign, "run", return_value=OTHER.encode()):
            with self.assertRaisesRegex(SystemExit, "Tag digest mismatch"):
                sign.validate("1.0.0", DIGEST, OTHER)

    def test_wrong_signature_subject(self):
        with patch.object(sys, "argv", ["sign_release.py", "--verify-only", "1.0.0", DIGEST, OTHER]), \
                patch.object(sign, "validate"), patch.object(sign, "run", return_value=b"[]"):
            with self.assertRaisesRegex(SystemExit, "No verified signature"):
                sign.main()

    def test_sign_failure_stops_release(self):
        with patch.object(sys, "argv", ["sign_release.py", "1.0.0", DIGEST, OTHER]), \
                patch.object(sign, "validate"), patch.object(sign, "unlock", return_value=("local", {})), \
                patch.object(sign.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "cosign")) as call:
            with self.assertRaises(subprocess.CalledProcessError):
                sign.main()
            self.assertEqual(call.call_count, 1)
            self.assertIn("--new-bundle-format=false", call.call_args.args[0])
            self.assertIn("--registry-referrers-mode=legacy", call.call_args.args[0])
            self.assertIn(sign.IMAGE_REPO + "@" + DIGEST, call.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
