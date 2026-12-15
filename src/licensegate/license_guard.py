"""
Dual-Mode Licensing & Webhook Verification Engine for LicenseGate CRA.

Mode 1 (`cloud_creem` — #07 GitHub Action):
  - Free (public repos + 1 private repo)
  - Team ($49/mo flat-rate, unlimited seats & repos via Creem.io MoR)
  - Org  ($149/mo flat-rate, unlimited orgs & EU CRA Art. 13 audit packs via Creem.io MoR)
  - Zero-source-upload online entitlement ping sending strictly
    {license_key, repo_org_sha256, action_version}.
  - Creem HMAC-SHA256 webhook signature verifier (`verify_creem_webhook()`).

Mode 2 (`airgap_perpetual` — #13 $299 Air-Gapped Docker / Coolify Appliance):
  - 100% offline signed license file (`LG-AIRGAP-v1`, canonical JSON + HMAC-SHA256).
  - Verifies customer org, license ID, seat/repo tier, issue date, and perpetual flag.
  - Generates cryptographic Customer Watermark:
      `Licensed to: <Org> | ID: <LicenseID> | SHA256: <sig_prefix>`
  - Strictly ZERO outbound network calls in air-gapped mode.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

ENGINE_VERSION = "2.0.0"

AIRGAP_FORMAT = "LG-AIRGAP-v1"
DEFAULT_ENTITLEMENT_ENDPOINT = "https://api.licensegate.dev/v1/entitlements/verify"
ALLOWED_PING_PAYLOAD_KEYS = frozenset({"license_key", "repo_org_sha256", "action_version"})

# Default signing secret for local verification / demo builds.
# Override via LICENSEGATE_AIRGAP_SECRET (or compile-time injection in build_nuitka.ps1) for production shipping.
DEFAULT_AIRGAP_SIGNING_SECRET = "lgcra_airgap_v1_default_secret_replace_for_release"

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

CLOUD_CREEM_TIERS: Dict[str, Dict[str, Any]] = {
    "free": {
        "billing_model": "free",
        "price_usd": 0,
        "interval": "month",
        "private_repos": 1,
        "seats": "unlimited",
        "features": [
            "spdx_ast_gate",
            "cyclonedx_1_6_sbom",
            "sarif_2_1_0",
            "pr_markdown_summary",
        ],
    },
    "team": {
        "billing_model": "creem_subscription",
        "price_usd": 49,
        "interval": "month",
        "private_repos": "unlimited",
        "seats": "unlimited",
        "features": [
            "spdx_ast_gate",
            "private_repo_gate",
            "pr_diff_mode",
            "org_allowlists",
            "cyclonedx_1_6_sbom",
            "sarif_2_1_0",
            "html_audit_report",
            "eu_cra_completeness_audit",
        ],
    },
    "org": {
        "billing_model": "creem_subscription",
        "price_usd": 149,
        "interval": "month",
        "private_repos": "unlimited",
        "seats": "unlimited",
        "features": [
            "spdx_ast_gate",
            "private_repo_gate",
            "pr_diff_mode",
            "org_allowlists",
            "cyclonedx_1_6_sbom",
            "sarif_2_1_0",
            "html_audit_report",
            "eu_cra_completeness_audit",
            "multi_org",
            "priority_spdx_catalog",
        ],
    },
    "airgap_perpetual": {
        "billing_model": "creem_onetime_perpetual",
        "price_usd": 299,
        "interval": "perpetual",
        "private_repos": "unlimited",
        "seats": "unlimited",
        "features": [
            "spdx_ast_gate",
            "private_repo_gate",
            "pr_diff_mode",
            "org_allowlists",
            "cyclonedx_1_6_sbom",
            "sarif_2_1_0",
            "html_audit_report",
            "eu_cra_completeness_audit",
            "airgap_offline_appliance",
            "customer_watermark",
            "zero_telemetry",
        ],
    },
    "airgap_site": {
        "billing_model": "creem_onetime_perpetual",
        "price_usd": 499,
        "interval": "perpetual",
        "private_repos": "unlimited",
        "seats": "unlimited_multi_vpc",
        "features": [
            "spdx_ast_gate",
            "private_repo_gate",
            "pr_diff_mode",
            "org_allowlists",
            "cyclonedx_1_6_sbom",
            "sarif_2_1_0",
            "html_audit_report",
            "eu_cra_completeness_audit",
            "airgap_offline_appliance",
            "customer_watermark",
            "zero_telemetry",
            "multi_vpc_site_license",
        ],
    },
}

_TIER_ALIASES: Dict[str, str] = {
    "public_free": "free",
    "starter": "team",
    "growth": "team",
    "compliance_pro": "org",
    "enterprise": "org",
    "appliance": "airgap_perpetual",
    "appliance_299": "airgap_perpetual",
    "perpetual": "airgap_perpetual",
    "site_499": "airgap_site",
}


def normalize_tier(tier: str) -> str:
    key = (tier or "").strip().lower()
    if key in CLOUD_CREEM_TIERS:
        return key
    if key in _TIER_ALIASES:
        return _TIER_ALIASES[key]
    return key


def is_airgap_enforced(explicit_airgap: bool = False) -> bool:
    """Return True when air-gap zero-egress mode is enforced by flag or environment."""
    if explicit_airgap:
        return True
    for var in ("AIRGAP_MODE", "LICENSEGATE_AIRGAP_MODE"):
        val = os.environ.get(var, "").strip().lower()
        if val in ("1", "true", "yes", "on"):
            return True
    return False


@dataclass
class LicenseVerifyResult:
    valid: bool
    mode: str  # "cloud_creem" | "airgap_perpetual" | "community_free" | "airgap_blocked"
    reason: str
    org: Optional[str] = None
    tier: Optional[str] = None
    license_id: Optional[str] = None
    seat_tier: Optional[str] = None
    issued_at: Optional[str] = None
    expires_at: Optional[str] = None
    perpetual: bool = False
    watermark: Optional[str] = None
    signature_prefix: Optional[str] = None
    features: List[str] = field(default_factory=list)
    zero_egress: bool = True
    zero_source_egress: bool = True
    ping_payload_keys: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "mode": self.mode,
            "reason": self.reason,
            "org": self.org,
            "tier": self.tier,
            "license_id": self.license_id,
            "seat_tier": self.seat_tier,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "perpetual": self.perpetual,
            "watermark": self.watermark,
            "signature_prefix": self.signature_prefix,
            "features": self.features,
            "zero_egress": self.zero_egress,
            "zero_source_egress": self.zero_source_egress,
            "ping_payload_keys": self.ping_payload_keys,
        }


# ---------------------------------------------------------------------------
# Mode 2: #13 $299 Air-Gapped Perpetual Offline License (LG-AIRGAP-v1)
# Strictly ZERO outbound network calls.
# ---------------------------------------------------------------------------

def _resolve_airgap_secret(secret: Optional[str] = None) -> bytes:
    raw = secret or os.environ.get("LICENSEGATE_AIRGAP_SECRET") or DEFAULT_AIRGAP_SIGNING_SECRET
    return raw.encode("utf-8")


def canonical_airgap_payload_bytes(payload: Dict[str, Any]) -> bytes:
    """Deterministic canonical UTF-8 byte sequence bound to format LG-AIRGAP-v1."""
    canonical_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"{AIRGAP_FORMAT}:{canonical_json}".encode("utf-8")


def build_customer_watermark(org: str, license_id: str, signature_sha256: str) -> str:
    """Build deterministic customer watermark embedded in SBOM, SARIF, Markdown & HTML."""
    sig_prefix = (signature_sha256 or "")[:16].lower()
    return f"Licensed to: {org} | ID: {license_id} | SHA256: {sig_prefix}"


def mint_airgap_license(
    org: str,
    license_id: Optional[str] = None,
    tier: str = "airgap_perpetual",
    seat_tier: str = "unlimited_seats_repos",
    issued_at: Optional[str] = None,
    perpetual: bool = True,
    expires_at: Optional[str] = None,
    price_usd: int = 299,
    secret: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Mint a signed offline LG-AIRGAP-v1 license object for the #13 $299 Air-Gapped Appliance.
    Zero network calls. Every field in the envelope is authenticated or validated.
    """
    clean_org = (org or "").strip()
    if not clean_org:
        raise ValueError("Customer org name must be non-empty.")

    norm_tier = normalize_tier(tier)
    if norm_tier not in ("airgap_perpetual", "airgap_site"):
        raise ValueError(f"Unsupported air-gap tier: {tier!r}. Use 'airgap_perpetual' or 'airgap_site'.")

    lic_id = (license_id or f"LG-AP-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}").strip()
    issued = issued_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not perpetual and not expires_at:
        raise ValueError("Non-perpetual license must specify expires_at (ISO-8601 UTC).")

    payload: Dict[str, Any] = {
        "airgap_only": True,
        "customer_org": clean_org,
        "expires_at": None if perpetual else expires_at,
        "issued_at": issued,
        "license_id": lic_id,
        "perpetual": bool(perpetual),
        "price_usd": int(price_usd),
        "product": "licensegate-cra-appliance",
        "seat_tier": (seat_tier or "unlimited_seats_repos").strip(),
        "tier": norm_tier,
    }

    sig_bytes = hmac.new(
        _resolve_airgap_secret(secret),
        canonical_airgap_payload_bytes(payload),
        hashlib.sha256,
    ).hexdigest()

    return {
        "format": AIRGAP_FORMAT,
        "payload": payload,
        "signature_sha256": sig_bytes,
    }


def _parse_iso_utc(ts_str: str) -> datetime:
    cleaned = ts_str.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def verify_airgap_license_dict(
    data: Any,
    expected_org: Optional[str] = None,
    secret: Optional[str] = None,
    now_utc: Optional[datetime] = None,
) -> LicenseVerifyResult:
    """
    Verify an offline LG-AIRGAP-v1 license dict 100% locally (strictly 0 outbound network calls).
    Rejects any structural mutation, unknown envelope fields, 1-byte payload/signature tampering,
    wrong signing secret, expiry (if non-perpetual), or org mismatch.
    """
    if not isinstance(data, dict):
        return LicenseVerifyResult(
            valid=False,
            mode="airgap_perpetual",
            reason="License payload is not a JSON object.",
            zero_egress=True,
        )

    allowed_envelope_keys = {"format", "payload", "signature_sha256"}
    if set(data.keys()) != allowed_envelope_keys:
        return LicenseVerifyResult(
            valid=False,
            mode="airgap_perpetual",
            reason=f"Unexpected license envelope keys: {sorted(data.keys())}",
            zero_egress=True,
        )

    if data.get("format") != AIRGAP_FORMAT:
        return LicenseVerifyResult(
            valid=False,
            mode="airgap_perpetual",
            reason=f"Unsupported license format: {data.get('format')!r} (expected {AIRGAP_FORMAT!r}).",
            zero_egress=True,
        )

    payload = data.get("payload")
    sig_hex = data.get("signature_sha256")
    if not isinstance(payload, dict):
        return LicenseVerifyResult(
            valid=False,
            mode="airgap_perpetual",
            reason="Missing or invalid 'payload' object in license file.",
            zero_egress=True,
        )
    if not isinstance(sig_hex, str) or not HEX64_RE.match(sig_hex):
        return LicenseVerifyResult(
            valid=False,
            mode="airgap_perpetual",
            reason="Invalid signature_sha256 format (must be 64-char hex).",
            zero_egress=True,
        )

    expected_sig = hmac.new(
        _resolve_airgap_secret(secret),
        canonical_airgap_payload_bytes(payload),
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(expected_sig.lower(), sig_hex.lower()):
        return LicenseVerifyResult(
            valid=False,
            mode="airgap_perpetual",
            reason="Cryptographic signature mismatch (license file tampered or wrong signing secret).",
            zero_egress=True,
        )

    org = str(payload.get("customer_org") or "").strip()
    lic_id = str(payload.get("license_id") or "").strip()
    tier = normalize_tier(str(payload.get("tier") or ""))
    seat_tier = str(payload.get("seat_tier") or "").strip()
    issued_at = str(payload.get("issued_at") or "").strip()
    perpetual = payload.get("perpetual")
    expires_at = payload.get("expires_at")

    if not org or not lic_id or not seat_tier or not issued_at or not isinstance(perpetual, bool):
        return LicenseVerifyResult(
            valid=False,
            mode="airgap_perpetual",
            reason="Incomplete signed payload metadata (missing customer_org/license_id/seat_tier/issued_at/perpetual).",
            zero_egress=True,
        )

    if tier not in ("airgap_perpetual", "airgap_site"):
        return LicenseVerifyResult(
            valid=False,
            mode="airgap_perpetual",
            reason=f"Invalid air-gap tier in license payload: {tier!r}",
            zero_egress=True,
        )

    try:
        _parse_iso_utc(issued_at)
    except ValueError:
        return LicenseVerifyResult(
            valid=False,
            mode="airgap_perpetual",
            reason=f"Invalid issued_at timestamp: {issued_at!r}",
            zero_egress=True,
        )

    if not perpetual:
        if not expires_at or not isinstance(expires_at, str):
            return LicenseVerifyResult(
                valid=False,
                mode="airgap_perpetual",
                reason="Non-perpetual license missing valid expires_at timestamp.",
                zero_egress=True,
            )
        try:
            exp_dt = _parse_iso_utc(expires_at)
        except ValueError:
            return LicenseVerifyResult(
                valid=False,
                mode="airgap_perpetual",
                reason=f"Invalid expires_at timestamp: {expires_at!r}",
                zero_egress=True,
            )
        ref_dt = now_utc or datetime.now(timezone.utc)
        if ref_dt > exp_dt:
            return LicenseVerifyResult(
                valid=False,
                mode="airgap_perpetual",
                reason=f"Air-gap license expired at {expires_at}.",
                org=org,
                tier=tier,
                license_id=lic_id,
                seat_tier=seat_tier,
                issued_at=issued_at,
                expires_at=expires_at,
                perpetual=False,
                zero_egress=True,
            )

    if expected_org and org != "*" and org.lower() != expected_org.strip().lower():
        return LicenseVerifyResult(
            valid=False,
            mode="airgap_perpetual",
            reason=f"Org mismatch: license bound to '{org}', expected '{expected_org}'.",
            org=org,
            tier=tier,
            license_id=lic_id,
            seat_tier=seat_tier,
            issued_at=issued_at,
            expires_at=expires_at if isinstance(expires_at, str) else None,
            perpetual=perpetual,
            zero_egress=True,
        )

    watermark = build_customer_watermark(org, lic_id, sig_hex)
    return LicenseVerifyResult(
        valid=True,
        mode="airgap_perpetual",
        reason=(
            f"Verified offline LG-AIRGAP-v1 {'perpetual ' if perpetual else ''}license "
            f"for {org} (0 outbound network calls)."
        ),
        org=org,
        tier=tier,
        license_id=lic_id,
        seat_tier=seat_tier,
        issued_at=issued_at,
        expires_at=expires_at if isinstance(expires_at, str) else None,
        perpetual=perpetual,
        watermark=watermark,
        signature_prefix=sig_hex[:16].lower(),
        features=list(CLOUD_CREEM_TIERS[tier]["features"]),
        zero_egress=True,
        zero_source_egress=True,
    )


def verify_airgap_license_file(
    license_path: Union[str, Path],
    expected_org: Optional[str] = None,
    secret: Optional[str] = None,
    now_utc: Optional[datetime] = None,
) -> LicenseVerifyResult:
    """Load and verify a local LG-AIRGAP-v1 license file (strictly 0 outbound network calls)."""
    path = Path(license_path)
    if not path.exists() or not path.is_file():
        return LicenseVerifyResult(
            valid=False,
            mode="airgap_perpetual",
            reason=f"Air-gap license file not found: {path}",
            zero_egress=True,
        )
    try:
        raw_text = path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return LicenseVerifyResult(
            valid=False,
            mode="airgap_perpetual",
            reason=f"Failed to read/parse air-gap license file ({exc}).",
            zero_egress=True,
        )
    return verify_airgap_license_dict(data, expected_org=expected_org, secret=secret, now_utc=now_utc)


# ---------------------------------------------------------------------------
# Mode 1: #07 Cloud Creem MoR Licensing & Creem HMAC-SHA256 Webhook Verifier
# Zero Stripe!
# ---------------------------------------------------------------------------

def verify_creem_webhook(
    raw_body: Union[bytes, str],
    signature_header: str,
    webhook_secret: str,
) -> Tuple[bool, str]:
    """
    Verify Creem.io webhook signature (`creem-signature` header) using HMAC-SHA256.
    Supports raw 64-char hex digest or `sha256=<64-hex>` format with constant-time compare.
    """
    if not webhook_secret or not isinstance(webhook_secret, str):
        return False, "Missing Creem webhook secret."
    if not signature_header or not isinstance(signature_header, str):
        return False, "Missing creem-signature header."

    provided = signature_header.strip()
    if provided.lower().startswith("sha256="):
        provided = provided[7:].strip()

    if not HEX64_RE.match(provided):
        return False, "Malformed Creem webhook signature format (expected 64-char hex HMAC-SHA256)."

    body_bytes = raw_body.encode("utf-8") if isinstance(raw_body, str) else bytes(raw_body)
    expected = hmac.new(
        webhook_secret.encode("utf-8"),
        body_bytes,
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(expected.lower(), provided.lower()):
        return False, "Invalid Creem webhook HMAC-SHA256 signature (tampered payload or secret mismatch)."

    return True, "Creem HMAC-SHA256 webhook signature verified."


def parse_creem_webhook_event(
    raw_body: Union[bytes, str],
    signature_header: str,
    webhook_secret: str,
) -> Dict[str, Any]:
    """Verify Creem webhook HMAC-SHA256 signature and return parsed JSON event dict."""
    ok, reason = verify_creem_webhook(raw_body, signature_header, webhook_secret)
    if not ok:
        raise ValueError(f"Creem webhook rejected: {reason}")
    text = raw_body.decode("utf-8") if isinstance(raw_body, bytes) else raw_body
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("Creem webhook payload must be a JSON object.")
    return parsed


def build_entitlement_ping_payload(
    license_key: str,
    repo_org: str,
    action_version: str = ENGINE_VERSION,
) -> Dict[str, str]:
    """
    Build strictly minimal zero-source-upload entitlement ping payload for Cloud Creem tier:
    ONLY {license_key, repo_org_sha256, action_version}.
    Zero source code, zero filenames, zero dependency names, zero plaintext org slug.
    """
    org_norm = (repo_org or "unknown-org").strip().lower()
    org_hash = hashlib.sha256(org_norm.encode("utf-8")).hexdigest()
    payload = {
        "license_key": license_key.strip(),
        "repo_org_sha256": org_hash,
        "action_version": action_version,
    }
    if set(payload.keys()) != ALLOWED_PING_PAYLOAD_KEYS:
        raise ValueError("Entitlement ping payload key contract violated.")
    return payload


def verify_cloud_creem_license(
    license_key: str,
    repo_org: str,
    endpoint: str = DEFAULT_ENTITLEMENT_ENDPOINT,
    action_version: str = ENGINE_VERSION,
    airgap: bool = False,
    timeout_s: float = 5.0,
    transport: Optional[Callable[[str, bytes, Dict[str, str], float], Dict[str, Any]]] = None,
) -> LicenseVerifyResult:
    """
    Validate a Cloud Creem Team ($49/mo) or Org ($149/mo) flat-rate license key.
    Strictly refuses any outbound network call when AIRGAP_MODE=1 or airgap=True.
    """
    if is_airgap_enforced(airgap):
        return LicenseVerifyResult(
            valid=False,
            mode="airgap_blocked",
            reason="AIRGAP_MODE=1 prohibits outbound Creem HTTP verification; mount a signed LG-AIRGAP-v1 license.lic instead.",
            zero_egress=True,
            zero_source_egress=True,
        )

    if not license_key or not isinstance(license_key, str) or not license_key.strip():
        return LicenseVerifyResult(
            valid=False,
            mode="cloud_creem",
            reason="Missing Creem license key.",
            zero_egress=True,
            zero_source_egress=True,
        )

    payload = build_entitlement_ping_payload(license_key, repo_org, action_version=action_version)
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": f"LicenseGate-CRA/{action_version}",
    }

    try:
        if transport is not None:
            data = transport(endpoint, body, headers, timeout_s)
        else:
            req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8"))

        active = bool(data.get("valid")) or str(data.get("status", "")).lower() in ("active", "valid")
        tier = normalize_tier(str(data.get("tier") or "team"))
        tier_info = CLOUD_CREEM_TIERS.get(tier, CLOUD_CREEM_TIERS["team"])
        feats = list(data.get("features") or tier_info["features"])
        return LicenseVerifyResult(
            valid=active,
            mode="cloud_creem",
            reason=(
                f"Creem Cloud {tier} entitlement active (0 bytes source egress; "
                "sent strictly {license_key, repo_org_sha256, action_version})."
                if active
                else str(data.get("reason") or f"Creem entitlement rejected (status={data.get('status')}).")
            ),
            org=payload["repo_org_sha256"][:16] + "...",
            tier=tier if active else None,
            license_id=str(data.get("creem_license_id") or data.get("id") or "") or None,
            seat_tier="unlimited",
            expires_at=data.get("expires_utc") or data.get("expires_at"),
            perpetual=False,
            features=feats if active else [],
            zero_egress=False,
            zero_source_egress=True,
            ping_payload_keys=sorted(payload.keys()),
        )
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return LicenseVerifyResult(
            valid=False,
            mode="cloud_creem",
            reason=f"Creem entitlement endpoint unreachable ({exc}); for offline VPCs use the $299 Air-Gapped Perpetual Appliance with license.lic.",
            zero_egress=False,
            zero_source_egress=True,
            ping_payload_keys=sorted(payload.keys()),
        )
