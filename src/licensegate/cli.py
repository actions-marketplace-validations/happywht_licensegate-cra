#!/usr/bin/env python3
"""
LicenseGate CRA Production CLI (`python -m licensegate.cli`).

Zero external dependencies (Python 3.12 stdlib only).
Supports:
  - Lockfile & CycloneDX JSON scanning (`package-lock.json`, `requirements.txt`,
    `pyproject.toml`, `Cargo.lock`, `go.mod`, CycloneDX JSON SBOMs)
  - PR base-vs-head diff gating & version-bump rug-pull detection
  - EU CRA Regulation (EU) 2024/2847 Art. 13 completeness auditing
  - CycloneDX 1.6 SBOM, SARIF 2.1.0, Markdown, and zero-CDN HTML report generation
  - Dual licensing: Mode 1 Cloud Creem (`--license-key`) & Mode 2 #13 Air-Gapped Perpetual (`--license-file --airgap`)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Dict, Optional, Sequence

from .engine import (
    PolicyConfig,
    __version__,
    load_policy,
    run_full_scan,
)
from .license_guard import (
    DEFAULT_ENTITLEMENT_ENDPOINT,
    LicenseVerifyResult,
    is_airgap_enforced,
    verify_airgap_license_file,
    verify_cloud_creem_license,
)


def _resolve_license(args: argparse.Namespace, policy: PolicyConfig) -> Optional[LicenseVerifyResult]:
    airgap = is_airgap_enforced(getattr(args, "airgap", False))
    lic_file = getattr(args, "license_file", None) or os.environ.get("LICENSE_FILE")
    lic_key = getattr(args, "license_key", None) or os.environ.get("LICENSEGATE_KEY")

    if lic_file:
        return verify_airgap_license_file(
            license_path=lic_file,
            expected_org=getattr(args, "expected_org", None),
            secret=getattr(args, "signing_secret", None),
        )

    if lic_key:
        return verify_cloud_creem_license(
            license_key=lic_key,
            repo_org=getattr(args, "github_org", None) or policy.org,
            endpoint=getattr(args, "entitlement_endpoint", DEFAULT_ENTITLEMENT_ENDPOINT),
            airgap=airgap,
        )

    return None


def _write_text(path: Path, text: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return str(path)


def _cmd_scan(args: argparse.Namespace) -> int:
    airgap = is_airgap_enforced(args.airgap)
    if airgap:
        os.environ["AIRGAP_MODE"] = "1"

    policy = load_policy(args.policy) if args.policy else PolicyConfig()
    if args.fail_on_baseline:
        policy.fail_on_baseline_debt = True
    if args.fail_on_cra_incomplete:
        policy.fail_on_cra_incomplete = True

    lic_map: Dict[str, str] = {}
    if args.license_map:
        lic_map = json.loads(Path(args.license_map).read_text(encoding="utf-8"))

    lic_result = _resolve_license(args, policy)
    if args.require_license:
        if lic_result is None:
            print(
                "[LicenseGate CRA] LICENSE ERROR: --require-license enabled but neither "
                "--license-file (air-gapped) nor --license-key (Creem cloud) was supplied.",
                file=sys.stderr,
            )
            return 2
        if not lic_result.valid:
            print(f"[LicenseGate CRA] LICENSE ERROR: {lic_result.reason}", file=sys.stderr)
            return 2
    elif lic_result is not None and not lic_result.valid and args.license_file:
        # Fail closed if an explicit --license-file was provided and is invalid/tampered
        print(f"[LicenseGate CRA] LICENSE ERROR: {lic_result.reason}", file=sys.stderr)
        return 2

    target_path_str = args.sbom_in or args.lockfile
    if not target_path_str:
        print("[LicenseGate CRA] ERROR: Supply either --lockfile or --sbom-in.", file=sys.stderr)
        return 2

    target_path = Path(target_path_str)
    if not target_path.exists():
        print(f"[LicenseGate CRA] ERROR: Input file not found: {target_path}", file=sys.stderr)
        return 2

    head_text = target_path.read_text(encoding="utf-8")
    ecosystem = "cyclonedx" if args.sbom_in else args.ecosystem

    base_text: Optional[str] = None
    if args.base_lockfile:
        base_path = Path(args.base_lockfile)
        if not base_path.exists():
            print(f"[LicenseGate CRA] ERROR: Base lockfile not found: {base_path}", file=sys.stderr)
            return 2
        base_text = base_path.read_text(encoding="utf-8")

    go_sum_text: Optional[str] = None
    if args.go_sum and Path(args.go_sum).exists():
        go_sum_text = Path(args.go_sum).read_text(encoding="utf-8")
    elif (target_path.parent / "go.sum").exists():
        go_sum_text = (target_path.parent / "go.sum").read_text(encoding="utf-8")

    result = run_full_scan(
        head_content=head_text,
        filename=target_path.name,
        ecosystem=ecosystem,
        base_content=base_text,
        policy=policy,
        license_lookup=lic_map,
        go_sum_text=go_sum_text,
        pr_title=args.pr_title or f"Scan: {target_path.name}",
        license_result=lic_result,
    )

    gate = result["gate"]
    sbom = result["cyclonedx_sbom"]
    sarif = result["sarif"]
    digest = result["sbom_attestation_sha256"]

    # Resolve output file destinations cleanly
    out_dir = Path(args.out_dir) if args.out_dir else None
    sbom_path: Optional[Path] = Path(args.sbom_out) if args.sbom_out else (out_dir / "sbom-cyclonedx-1.6.json" if out_dir else None)
    md_path: Optional[Path] = Path(args.md_out) if args.md_out else (out_dir / "pr-gate-report.md" if out_dir else None)
    html_path: Optional[Path] = Path(args.html_out) if args.html_out else (out_dir / "pr-gate-report.html" if out_dir else None)
    json_path: Optional[Path] = Path(args.json_out) if args.json_out else (out_dir / "summary.json" if out_dir else None)

    sarif_path: Optional[Path] = None
    if args.sarif == "auto":
        sarif_path = (out_dir / "licensegate.sarif.json") if out_dir else Path("licensegate.sarif.json")
    elif args.sarif:
        sarif_path = Path(args.sarif)
    elif out_dir is not None:
        sarif_path = out_dir / "licensegate.sarif.json"

    written_sbom = _write_text(sbom_path, json.dumps(sbom, indent=2, ensure_ascii=False) + "\n") if sbom_path else ""
    written_sarif = _write_text(sarif_path, json.dumps(sarif, indent=2, ensure_ascii=False) + "\n") if sarif_path else ""
    written_md = _write_text(md_path, result["markdown"] + "\n") if md_path else ""
    written_html = _write_text(html_path, result["html_report"]) if html_path else ""
    if json_path:
        _write_text(json_path, json.dumps(gate, indent=2, ensure_ascii=False) + "\n")

    final_exit = int(gate["exit_code"]) if args.fail_on_violation else 0

    wm_suffix = f" | {result['watermark']}" if result["watermark"] else ""
    print(
        f"[LicenseGate CRA v{__version__}] {gate['status']} | "
        f"pkgs={gate['total_components']} (+{gate['new_components']} new) | "
        f"violations={gate['blocking_violations_count']} | "
        f"cra={result['cra_completeness']['completeness_score']}% | "
        f"score={gate['readiness_score']}/100 | "
        f"sbom_sha256={digest[:16]}... | airgap={airgap}{wm_suffix}"
    )

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"passed={'true' if gate['passed'] else 'false'}\n")
            fh.write(f"violations_count={gate['blocking_violations_count']}\n")
            fh.write(f"sbom_path={written_sbom}\n")
            fh.write(f"sarif_path={written_sarif}\n")
            fh.write(f"report_md_path={written_md}\n")
            fh.write(f"html_report_path={written_html}\n")
            fh.write(f"verdict={gate['status']}\n")
            fh.write(f"exit_code={final_exit}\n")
            fh.write(f"readiness_score={gate['readiness_score']}\n")
            fh.write(f"bsi_sha512_status={gate['bsi_sha512_status']}\n")
            fh.write(f"sbom_sha256={digest}\n")

    return final_exit


def _cmd_verify_license(args: argparse.Namespace) -> int:
    policy = PolicyConfig()
    res = _resolve_license(args, policy)
    if res is None:
        print(json.dumps({"valid": False, "reason": "No --license-file or --license-key supplied."}, indent=2))
        return 2
    print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    return 0 if res.valid else 2


def build_cli_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m licensegate.cli",
        description="LicenseGate CRA — Zero-Source-Upload Copyleft Gate & EU CRA CycloneDX 1.6 Engine",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("scan", help="Scan a lockfile or CycloneDX JSON SBOM locally (0 source upload)")
    ps.add_argument("--lockfile", "--head", dest="lockfile", help="Path to lockfile (package-lock.json, requirements.txt, pyproject.toml, Cargo.lock, go.mod)")
    ps.add_argument("--base-lockfile", "--base", dest="base_lockfile", help="Optional baseline lockfile for PR diff gating")
    ps.add_argument("--sbom-in", help="Path to an existing CycloneDX JSON SBOM to audit for copyleft & EU CRA completeness")
    ps.add_argument("--ecosystem", default="auto", choices=["auto", "npm", "pypi", "pyproject", "cargo", "golang", "cyclonedx"])
    ps.add_argument("--policy", help="Path to org policy JSON/YAML file")
    ps.add_argument("--license-map", help="Optional JSON file mapping package names to SPDX expressions")
    ps.add_argument("--go-sum", help="Optional path to go.sum for SHA-256 enrichment")
    ps.add_argument("--pr-title", help="PR or audit scan title")
    ps.add_argument("--out-dir", help="Directory to write SBOM, SARIF 2.1.0, Markdown, HTML & JSON outputs")
    ps.add_argument("--sarif", nargs="?", const="auto", default=None, help="Emit SARIF 2.1.0 report (optional explicit output path)")
    ps.add_argument("--sbom-out", help="Explicit output path for CycloneDX 1.6 SBOM JSON")
    ps.add_argument("--md-out", help="Explicit output path for Markdown PR comment")
    ps.add_argument("--html-out", help="Explicit output path for zero-CDN HTML report")
    ps.add_argument("--json-out", help="Explicit output path for JSON gate summary")
    ps.add_argument("--license-file", help="Path to #13 offline LG-AIRGAP-v1 license.lic file")
    ps.add_argument("--license-key", help="Creem cloud license key (or env LICENSEGATE_KEY)")
    ps.add_argument("--require-license", action="store_true", help="Fail closed (exit 2) if license is missing or invalid")
    ps.add_argument("--airgap", action="store_true", help="Enforce AIRGAP_MODE=1 (strictly 0 outbound network calls)")
    ps.add_argument("--expected-org", help="Optional expected customer org when verifying air-gap license")
    ps.add_argument("--signing-secret", help="Optional air-gap verification secret override")
    ps.add_argument("--github-org", help="GitHub org slug (SHA-256 hashed locally before cloud entitlement ping)")
    ps.add_argument("--entitlement-endpoint", default=DEFAULT_ENTITLEMENT_ENDPOINT)
    ps.add_argument(
        "--fail-on-violation",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Exit non-zero (1) on policy violations (use --no-fail-on-violation for audit-only mode)",
    )
    ps.add_argument("--fail-on-baseline", action="store_true", help="Also fail on pre-existing baseline debt")
    ps.add_argument("--fail-on-cra-incomplete", action="store_true", help="Also fail when EU CRA Art. 13 metadata is incomplete")

    pv = sub.add_parser("verify-license", help="Verify an air-gapped license.lic or cloud Creem key")
    pv.add_argument("--license-file", help="Path to LG-AIRGAP-v1 license.lic")
    pv.add_argument("--license-key", help="Creem cloud license key")
    pv.add_argument("--airgap", action="store_true")
    pv.add_argument("--expected-org")
    pv.add_argument("--github-org")
    pv.add_argument("--signing-secret")
    pv.add_argument("--entitlement-endpoint", default=DEFAULT_ENTITLEMENT_ENDPOINT)

    sub.add_parser("version", help="Print LicenseGate CRA version")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_cli_parser()
    args = parser.parse_args(argv)
    if args.cmd == "scan":
        return _cmd_scan(args)
    if args.cmd == "verify-license":
        return _cmd_verify_license(args)
    if args.cmd == "version":
        print(f"LicenseGate CRA {__version__}")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
