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
