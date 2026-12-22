#!/usr/bin/env python3
"""Unit tests for scripts/generate-vex.py."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

MOD_PATH = Path(__file__).with_name("generate-vex.py")
SPEC = importlib.util.spec_from_file_location("generate_vex", MOD_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class GenerateVEXTests(unittest.TestCase):
    def _write_sbom(self, d: Path) -> Path:
        p = d / "cau.cdx.json"
        p.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "metadata": {
                        "component": {
                            "name": "cau",
                            "version": "0.9.0",
                            "purl": "pkg:golang/github.com/s-b-repo/cau@v0.9.0",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        return p

    def test_empty_template_is_honest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sbom = self._write_sbom(Path(td))
            out = Path(td) / "cau.openvex.json"
            rc = MOD.main(
                ["--sbom", str(sbom), "--output", str(out), "--timestamp", "2026-12-22T00:00:00Z"]
            )
            self.assertEqual(rc, 0)
            doc = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(doc["@context"], "https://openvex.dev/ns/v0.2.0")
            self.assertEqual(doc["statements"], [])

    def test_triaged_statement_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sbom = self._write_sbom(Path(td))
            out = Path(td) / "triaged.openvex.json"
            rc = MOD.main(
                [
                    "--sbom",
                    str(sbom),
                    "--output",
                    str(out),
                    "--timestamp",
                    "2026-12-22T00:00:00Z",
                    "--statement",
                    "CVE-2026-0001:not_affected:vulnerable_code_not_present:Unused dependency path",
                ]
            )
            self.assertEqual(rc, 0)
            doc = json.loads(out.read_text(encoding="utf-8"))
            stmt = doc["statements"][0]
            self.assertEqual(stmt["vulnerability"]["name"], "CVE-2026-0001")
            self.assertEqual(stmt["status"], "not_affected")
            self.assertEqual(stmt["justification"], "vulnerable_code_not_present")
            self.assertEqual(stmt["products"][0]["@id"], "pkg:golang/github.com/s-b-repo/cau@v0.9.0")

            bad = MOD.main(
                [
                    "--sbom",
                    str(sbom),
                    "--output",
                    str(out),
                    "--statement",
                    "CVE-2026-0002:bogus_status",
                ]
            )
            self.assertEqual(bad, 1)


if __name__ == "__main__":
    unittest.main()
