"""
LicenseGate CRA — Zero-Source-Upload OSS Copyleft Gate & EU CRA CycloneDX 1.6 Appliance.

Dual commercial distribution:
  - #07 Cloud GitHub Action (Free / $49/mo Team / $149/mo Org via Creem.io MoR)
  - #13 Air-Gapped Docker / Coolify Perpetual Appliance ($299 one-time offline license)

Zero third-party runtime dependencies (Python 3.12 standard library only).
AUTOMATED TECHNICAL AUDIT — NOT LEGAL ADVICE.
"""

from __future__ import annotations

__version__ = "2.0.0"

from .engine import (
    LEGAL_DISCLAIMER_FULL,
    LEGAL_DISCLAIMER_SHORT,
    PolicyConfig,
    audit_cra_completeness,
    build_cyclonedx_1_6,
    build_sarif_2_1_0,
    evaluate_pr_gate,
    evaluate_spdx_expression,
    load_policy,
    parse_cyclonedx_json,
    parse_lockfile,
    parse_lockfile_content,
    render_html_audit_report,
    run_full_scan,
    verify_sbom_attestation,
)
from .license_guard import (
    AIRGAP_FORMAT,
    CLOUD_CREEM_TIERS,
    LicenseVerifyResult,
    build_customer_watermark,
    build_entitlement_ping_payload,
    is_airgap_enforced,
    mint_airgap_license,
    parse_creem_webhook_event,
    verify_airgap_license_dict,
    verify_airgap_license_file,
    verify_cloud_creem_license,
    verify_creem_webhook,
)

__all__ = [
    "__version__",
    "AIRGAP_FORMAT",
    "CLOUD_CREEM_TIERS",
    "LEGAL_DISCLAIMER_FULL",
    "LEGAL_DISCLAIMER_SHORT",
    "LicenseVerifyResult",
    "PolicyConfig",
    "audit_cra_completeness",
    "build_customer_watermark",
    "build_cyclonedx_1_6",
    "build_entitlement_ping_payload",
    "build_sarif_2_1_0",
    "evaluate_pr_gate",
    "evaluate_spdx_expression",
    "is_airgap_enforced",
    "load_policy",
    "mint_airgap_license",
    "parse_creem_webhook_event",
    "parse_cyclonedx_json",
    "parse_lockfile",
    "parse_lockfile_content",
    "render_html_audit_report",
    "run_full_scan",
    "verify_airgap_license_dict",
    "verify_airgap_license_file",
    "verify_cloud_creem_license",
    "verify_creem_webhook",
    "verify_sbom_attestation",
]
