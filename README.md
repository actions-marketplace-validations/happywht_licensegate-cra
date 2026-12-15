# LicenseGate CRA — Zero-Source AGPL/Copyleft Gate & EU CRA CycloneDX 1.6 Appliance

> **AUTOMATED TECHNICAL AUDIT — NOT LEGAL ADVICE.**

Production launch package delivering **both** commercial distribution channels from a single zero-dependency Python 3.12 engine:

- **Offer `#07` — Cloud GitHub Action**: Free (public + 1 private repo) / **`$49/mo` Team** / **`$149/mo` Org** flat-rate unlimited seats via **Creem.io Merchant of Record**.
- **Offer `#13` — Air-Gapped Docker / Coolify Perpetual Appliance**: **`$299` One-Time Perpetual License** running 100% offline (`AIRGAP_MODE=1`) inside buyer VPCs with fail-closed `LG-AIRGAP-v1` licensing and cryptographic Customer Watermarks embedded into every CycloneDX 1.6 SBOM, SARIF 2.1.0, Markdown, and HTML report.

---

## Directory Layout

```text
launches/licensegate_cra/
├── src/licensegate/
│   ├── __init__.py          # Package exports & version (2.0.0)
│   ├── engine.py            # SPDX AST scanner, EU CRA Art. 13 auditor, CycloneDX 1.6, SARIF 2.1.0, HTML/MD
│   ├── license_guard.py     # Mode 1 Cloud Creem + HMAC webhook verifier & Mode 2 LG-AIRGAP-v1 offline verifier
│   ├── keygen_cli.py        # Seller-side CLI to mint & verify signed $299 perpetual license.lic files
│   ├── cli.py               # Production CLI (`python -m licensegate.cli scan ...`)
│   └── appliance_server.py  # Zero-dep stdlib HTTP server (`GET /health`, `POST /api/v1/scan`)
├── action.yml               # Production composite GitHub Action (<2s startup, 0 pip deps)
├── policy.example.json      # Org policy & allowlist example
├── .github/workflows/
│   └── licensegate-example.yml
├── appliance/
│   ├── Dockerfile           # Multi-stage hardened Python 3.12-slim container (UID 10001, AIRGAP_MODE=1)
│   ├── docker-compose.yml   # Read-only rootfs, cap_drop ALL, ./license.lic:ro, internal air-gap network
│   ├── coolify-template.json
│   ├── build_nuitka.ps1     # PS5.1 Nuitka obfuscated standalone binary builder template
│   └── AIRGAP_BUYER_RUNBOOK.md
├── public/                  # Zero-CDN Cloudflare Pages landing site (index.html, _headers, robots.txt, sitemap.xml)
├── docs/                    # GitHub Marketplace, Creem & Appliance copy, Privacy, Security, Support
├── deploy_licensegate.ps1   # PowerShell 5.1 preflight & release helper (-DryRun default)
└── verify_launch07_13.py    # Exhaustive automated verification suite
```

---

## Quickstart Commands (Windows PowerShell 5.1)

### 1. Run the Exhaustive Verification Suite

```powershell
cd d:\工作\城建院\2612\金融earnmoney\launches\licensegate_cra
python verify_launch07_13.py
```

### 2. Run the Preflight Release Helper (Dry-Run)

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy_licensegate.ps1 -DryRun
```

### 3. Scan Any Lockfile or CycloneDX JSON Locally via CLI

```powershell
$env:PYTHONPATH = ".\src"
python -m licensegate.cli scan --lockfile path\to\package-lock.json --policy .\policy.example.json --out-dir .\out --sarif --fail-on-violation
```

### 4. Mint & Verify a `$299` Air-Gapped Perpetual License (Seller Side)

```powershell
$env:PYTHONPATH = ".\src"
python -m licensegate.keygen_cli mint --org "Acme Robotics GmbH" --license-id "LG-AP-2026-0001" --out ".\appliance\license.lic"
python -m licensegate.keygen_cli verify --file ".\appliance\license.lic" --expected-org "Acme Robotics GmbH"
```

### 5. Run the Air-Gapped Appliance Locally (Custom Port)

```powershell
$env:PYTHONPATH = ".\src"
$env:AIRGAP_MODE = "1"
$env:REQUIRE_LICENSE = "1"
python -m licensegate.appliance_server --host 127.0.0.1 --port 8080 --license-file .\appliance\license.lic
```
