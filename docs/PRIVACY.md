# Privacy Policy — LicenseGate CRA

**Effective Date**: December 14, 2026

## 1. Zero-Source-Upload Core Architecture

LicenseGate CRA is architected from day one so that **zero bytes of your source code, lockfiles, package manifests, dependency names, repository names, or SBOM contents ever leave your CI runner or private VPC**.

All parsing, SPDX AST evaluation, EU CRA Art. 13 completeness auditing, CycloneDX 1.6 SBOM generation, SARIF 2.1.0 generation, and HTML/Markdown rendering execute **100% locally**.

## 2. Data Transmitted by Deployment Mode

### A. `#13` Air-Gapped Perpetual Appliance (`$299` Docker / Coolify)
- **Outbound Network Calls**: **Strictly ZERO (`0` bytes)**.
- `AIRGAP_MODE=1` is enforced at runtime; outbound HTTP entitlement calls are programmatically blocked.
- License verification reads only your locally mounted `LG-AIRGAP-v1` `license.lic` file.

### B. `#07` Cloud GitHub Action (Free Tier)
- **Outbound Network Calls**: **Strictly ZERO (`0` bytes)** when no paid cloud license key is configured.

### C. `#07` Cloud GitHub Action (Paid Team `$49/mo` & Org `$149/mo` Tiers)
- Performs a single lightweight HTTPS verification ping (`POST /v1/entitlements/verify`) transmitting **strictly 3 fields**:
  ```json
  {
    "license_key": "<creem_license_key>",
    "repo_org_sha256": "<64-char SHA-256 digest of lowercase org slug>",
    "action_version": "2.0.0"
  }
  ```
- Plaintext organization names, repository slugs, lockfile contents, dependency names, and scan verdicts are **never transmitted**.

## 3. Billing & Merchant of Record Data (GDPR)

All checkout payments, EU VAT/GST calculation, receipts, and tax records are processed by **Creem.io** acting as Merchant of Record. LicenseGate CRA never receives or stores payment card numbers. For `#13` perpetual license fulfillment, we retain only your legal organization name, billing contact email, and generated `license_id` to support license re-issuance and optional annual rule-pack updates.

## 4. Static Marketing Site (`licensegate.dev`)

Our landing page loads **zero third-party scripts, zero external fonts, zero CDN assets, zero advertising trackers, and zero analytics beacons**.

## 5. Contact

For GDPR data-access or deletion requests, contact `privacy@licensegate.dev`.
