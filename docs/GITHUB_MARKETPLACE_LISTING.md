# GitHub Marketplace Listing — LicenseGate CRA (`#07`)

> **AUTOMATED TECHNICAL AUDIT — NOT LEGAL ADVICE.**

## Listing Metadata

- **Action Name**: `LicenseGate CRA — Copyleft PR Gate & EU CRA CycloneDX 1.6 SBOM`
- **Primary Category**: `Security`
- **Secondary Category**: `Dependency management`
- **Icon / Color**: `shield` / `blue`
- **Runtime**: Composite Action (Python 3.12 stdlib only — **0 pip installs**, `<2s` cold start)

---

## Short Description (<= 125 chars)

Zero-source AGPL/SSPL/GPL copyleft PR gate + EU CRA (Reg. 2024/2847 Art. 13) CycloneDX 1.6 SBOM & SARIF 2.1.0 generator.

---

## Marketplace Body Copy

### Stop AI-Introduced AGPL & SSPL Contamination Before Merge

One transitive dependency buried three levels deep in `package-lock.json`, `requirements.txt`, `Cargo.lock`, or `go.mod` can stall an M&A close or trigger EU Cyber Resilience Act non-compliance.

**LicenseGate CRA** runs **100% locally inside your GitHub Runner** using Python 3.12 standard library only — **zero pip installs, zero third-party runtime dependencies, and zero bytes of source code ever leave your CI runner**.

### Key Capabilities

1. **Zero-False-Positive SPDX Boolean AST**: Properly parses `(MIT OR GPL-3.0-only)` (elects `MIT` -> PASS), `(MIT AND AGPL-3.0-only)` (HARD BLOCK), `GPL-2.0-only WITH Classpath-exception-2.0`, and nested parentheses.
2. **PR Diff & License Rug-Pull Detection**: Compares PR head vs base lockfiles to block newly introduced AGPL/SSPL/GPL/BUSL/NOASSERTION dependencies and version-bump license regressions (`MIT -> BUSL-1.1`) without drowning teams in legacy baseline debt.
3. **EU CRA Regulation (EU) 2024/2847 Art. 13 & BSI TR-03183-2 v2.1 Ready**:
   - Emits strict **CycloneDX 1.6 JSON SBOM** with tamper-evident SHA-256 attestation.
   - Audits missing `supplier`, `purl`, pinned `version`, SPDX licenses, and SHA-512 hash coverage.
   - Outputs **SARIF 2.1.0** for native GitHub Code Scanning alerts, plus Markdown PR comments and zero-CDN interactive HTML audit dossiers.
4. **6 Ecosystems Out-of-the-Box**: `package-lock.json`, `requirements.txt`, `pyproject.toml`, `Cargo.lock`, `go.mod` (+ `go.sum`), and existing CycloneDX JSON SBOMs.

### Transparent Flat-Rate Pricing (Unlimited Developer Seats)

| Tier | Price | Includes |
| :--- | :--- | :--- |
| **Free** | `$0/mo` | Unlimited public repos + 1 private repo, SPDX AST gate, CycloneDX 1.6, SARIF 2.1.0 |
| **Team** | `$49/mo` flat-rate | Unlimited private repos & seats, PR diff gate, org allowlists, HTML audit dossiers (via Creem.io MoR) |
| **Org** | `$149/mo` flat-rate | Unlimited GitHub orgs, EU CRA Art. 13 full audit packs, priority SPDX catalog updates (via Creem.io MoR) |
| **Air-Gapped Appliance (`#13`)** | **`$299` one-time perpetual** | Self-hosted Docker & Coolify VPC container, `AIRGAP_MODE=1`, offline signed `license.lic`, cryptographic customer watermark, zero telemetry |

### Minimal Workflow Snippet

```yaml
- name: Run LicenseGate CRA
  uses: licensegate/licensegate-cra@v2
  with:
    lockfile: "package-lock.json"
    policy-file: "policy.example.json"
    license-key: ${{ secrets.LICENSEGATE_KEY }}
    out-dir: "licensegate-artifacts"
    fail-on-violation: "true"
```

### Action Outputs

- `passed` (`true` / `false`)
- `violations_count` (integer blocking count)
- `sbom_path` (EU CRA CycloneDX 1.6 JSON path)
- `sarif_path` (SARIF 2.1.0 path for `github/codeql-action/upload-sarif@v3`)
- `report_md_path` (PR Markdown report path)
- `html_report_path` (self-contained HTML audit dossier path)
