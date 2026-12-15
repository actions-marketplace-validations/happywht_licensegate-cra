# Support Guide — LicenseGate CRA

> **AUTOMATED TECHNICAL AUDIT — NOT LEGAL ADVICE.**

## Support Channels & Response Targets

| Tier | Channel | Target Response Time |
| :--- | :--- | :--- |
| **Free (`#07`)** | GitHub Issues / Discussions | Community best-effort |
| **Team (`$49/mo`)** | Email (`support@licensegate.dev`) | 2 business days |
| **Org (`$149/mo`)** | Priority Email (`priority@licensegate.dev`) | 1 business day |
| **Air-Gapped Appliance (`$299` Perpetual)** | Direct Onboarding Email (`appliance@licensegate.dev`) | 1 business day (installation & license re-issue) |

---

## Frequently Asked Questions

### 1. Why did a `requirements.txt` or `Cargo.lock` scan report `PARTIAL_HASH_SHA256_ONLY`?
BSI TR-03183-2 v2.1 specifies SHA-512 digests for EU CRA technical documentation files. While npm `package-lock.json` embeds SHA-512 SRI hashes natively (`FULL_BSI_SHA512`), PyPI `requirements.txt --hash`, Rust `Cargo.lock`, and Go `go.sum` emit SHA-256 by default. LicenseGate CRA transparently flags this status and provides CI hashing instructions so your team is never blindsided during a notified-body audit.

### 2. Why did `POST /api/v1/scan` return `HTTP 403 Forbidden`?
The `#13` appliance runs fail-closed (`REQUIRE_LICENSE=1`). Check `GET /health` to see the exact `license_reason` (e.g., `/app/license.lic` not mounted, wrong file permissions, or file corrupted during transfer). Verify locally with:
```bash
PYTHONPATH=src python3 -m licensegate.keygen_cli verify --file ./appliance/license.lic
```

### 3. How do I allowlist an internal commercial SDK with `NOASSERTION`?
Add a scoped, time-bounded rule with legal justification and `expires_on` in your `policy.json` (see `policy.example.json`). Expired allowlist rules automatically fail closed and re-surface in audit reports.

### 4. Can we audit an existing CycloneDX JSON SBOM from Syft or Trivy?
Yes! Pass `--sbom-in path/to/sbom.cdx.json` via CLI / GitHub Action, or send `"sbom_content": ...` to `POST /api/v1/scan`. LicenseGate CRA evaluates all SPDX license expressions AND audits EU CRA Art. 13 completeness (missing `supplier`, `purl`, `version`, and `license` fields).
