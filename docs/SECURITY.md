# Security Policy — LicenseGate CRA

## 1. Supply-Chain Minimization (Zero Third-Party Runtime Dependencies)

Both the `#07` GitHub Action and the `#13` Air-Gapped Perpetual Appliance run strictly on **Python 3.12 standard library modules** (`json`, `tomllib`, `hashlib`, `hmac`, `http.server`, `re`, `urllib`).

- **0 third-party `pip` runtime packages** -> eliminates transitive dependency vulnerabilities inside your compliance scanner itself.
- **0 external CDN fetches** in generated HTML reports and documentation portal.

## 2. Hardened Container Controls (`#13` Air-Gapped Appliance)

The `appliance/Dockerfile` and `appliance/docker-compose.yml` enforce defense-in-depth:

| Control | Implementation |
| :--- | :--- |
| **Non-root execution** | Dedicated `licensegate` user (`UID 10001`, `/usr/sbin/nologin`) |
| **Read-only root filesystem** | `read_only: true` with `tmpfs: /tmp:noexec,nosuid,size=32m` |
| **Linux capabilities** | `cap_drop: [ALL]` + `security_opt: [no-new-privileges:true]` |
| **Zero outbound internet** | `AIRGAP_MODE=1` + optional Docker `internal: true` network |
| **Fail-closed licensing** | `REQUIRE_LICENSE=1` returns `HTTP 403` on missing or 1-byte tampered `license.lic` |
| **Request size cap** | `10 MB` hard cap on `POST /api/v1/scan` prevents memory exhaustion DoS |

## 3. Cryptographic Integrity

- **CycloneDX 1.6 SBOM Attestation**: Canonical JSON SHA-256 digest (`licensegate:sbom-sha256-attestation`) covers all components, hashes, EU CRA metadata, and customer watermarks. Verified via `verify_sbom_attestation()`.
- **Offline License Integrity (`LG-AIRGAP-v1`)**: Canonical payload signed with HMAC-SHA256 verified in constant time (`hmac.compare_digest`). Any 1-byte modification in payload or signature fails verification immediately.
- **Creem Webhook Integrity**: `verify_creem_webhook()` verifies `creem-signature` using constant-time HMAC-SHA256 comparison over raw HTTP request bytes.

## 4. Reporting a Vulnerability

Do **not** open public GitHub issues for security vulnerabilities. Report privately to `security@licensegate.dev` with reproduction steps. We acknowledge reports within 48 hours and publish patches with SHA-256 release manifests.
