#!/usr/bin/env python3
"""Generate an OpenVEX v0.2.0 JSON document from a CycloneDX SBOM.

This tool never invents clean/not-affected statements: with no --statement
arguments it emits an honest empty statements list referencing the SBOM's
metadata component, ready for security triage to populate.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

VALID_STATUSES = {
    "not_affected",
    "affected",
    "fixed",
    "under_investigation",
}

VALID_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}


def parse_statement(raw: str) -> dict:
    parts = raw.split(":", 3)
    if len(parts) < 2:
        raise ValueError(
            f"invalid --statement {raw!r}: expected VULN_ID:STATUS[:JUSTIFICATION[:IMPACT]]"
        )
    vuln_id = parts[0].strip()
    status = parts[1].strip()
    justification = parts[2].strip() if len(parts) >= 3 else ""
    impact = parts[3].strip() if len(parts) >= 4 else ""
    if not vuln_id:
        raise ValueError(f"empty vulnerability ID in statement {raw!r}")
    if status not in VALID_STATUSES:
        raise ValueError(
            f"invalid OpenVEX status {status!r}; allowed: {sorted(VALID_STATUSES)}"
        )
    stmt: dict = {
        "vulnerability": {"name": vuln_id},
        "status": status,
    }
    if justification:
        if justification not in VALID_JUSTIFICATIONS:
            raise ValueError(
                f"invalid OpenVEX justification {justification!r}; allowed: {sorted(VALID_JUSTIFICATIONS)}"
            )
        if status != "not_affected":
            raise ValueError("justification is only valid for status 'not_affected'")
        stmt["justification"] = justification
    if impact:
        if status == "not_affected":
            stmt["impact_statement"] = impact
        else:
            stmt["status_notes"] = impact
    return stmt


def load_sbom_products(sbom_path: Path, explicit_product: str) -> list[dict]:
    doc = json.loads(sbom_path.read_text(encoding="utf-8"))
    if doc.get("bomFormat") != "CycloneDX":
        raise ValueError(f"{sbom_path} is not a CycloneDX SBOM (bomFormat={doc.get('bomFormat')!r})")
    products: list[dict] = []
    if explicit_product:
        products.append({"@id": explicit_product})
    else:
        comp = (doc.get("metadata") or {}).get("component") or {}
        ident = comp.get("purl") or comp.get("bom-ref") or comp.get("name")
        if not ident:
            raise ValueError(
                f"{sbom_path} has no metadata.component purl/bom-ref/name; pass --product explicitly"
            )
        version = comp.get("version") or ""
        if not comp.get("purl") and version and "@" not in ident:
            ident = f"{ident}@{version}"
        products.append({"@id": ident})
    return products


def build_vex(
    sbom_path: Path,
    product: str,
    author: str,
    role: str,
    raw_statements: list[str],
    timestamp: str,
) -> dict:
    products = load_sbom_products(sbom_path, product)
    statements = []
    for raw in raw_statements:
        stmt = parse_statement(raw)
        stmt["products"] = products
        statements.append(stmt)
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://github.com/s-b-repo/cau/vex/{timestamp.replace(':', '').replace('-', '')}",
        "author": author,
        "role": role,
        "timestamp": timestamp,
        "version": 1,
        "tooling": "cau scripts/generate-vex.py",
        "statements": statements,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sbom", required=True, type=Path, help="Input CycloneDX JSON SBOM")
    parser.add_argument("--output", required=True, type=Path, help="Output OpenVEX JSON file")
    parser.add_argument("--product", default="", help="Override OpenVEX product @id / purl")
    parser.add_argument("--author", default="CAU Security Team", help="OpenVEX author string")
    parser.add_argument("--role", default="Document Creator", help="OpenVEX author role")
    parser.add_argument(
        "--timestamp",
        default="",
        help="RFC3339 UTC timestamp (defaults to current UTC time)",
    )
    parser.add_argument(
        "--statement",
        action="append",
        default=[],
        help="Triaged statement VULN_ID:STATUS[:JUSTIFICATION[:IMPACT]] (repeatable)",
    )
    args = parser.parse_args(argv)
    ts = args.timestamp or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        doc = build_vex(args.sbom, args.product, args.author, args.role, args.statement, ts)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"generate-vex: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
