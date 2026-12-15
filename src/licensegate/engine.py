"""
LicenseGate CRA Production Engine — Zero-Source-Upload Copyleft Scanner,
EU CRA (Regulation (EU) 2024/2847 Art. 13) Completeness Auditor,
CycloneDX 1.6 SBOM Generator, SARIF 2.1.0 Reporter, and Zero-Egress HTML/Markdown Builder.

Zero external runtime dependencies (Python 3.12 standard library only).
100% of lockfile/SBOM parsing, SPDX AST evaluation, hash decoding, policy checks,
and artifact generation execute strictly locally. ZERO source code ever leaves the runner/VPC.

AUTOMATED TECHNICAL AUDIT — NOT LEGAL ADVICE.
"""

from __future__ import annotations

import base64
import binascii
import copy
import fnmatch
import hashlib
import hmac
import html as html_lib
import json
import re
import time
import tomllib
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from urllib.parse import quote, urlparse

from .license_guard import ENGINE_VERSION, LicenseVerifyResult

__version__ = ENGINE_VERSION

LEGAL_DISCLAIMER_SHORT = "AUTOMATED TECHNICAL AUDIT — NOT LEGAL ADVICE"
LEGAL_DISCLAIMER_FULL = (
    "AUTOMATED TECHNICAL AUDIT — NOT LEGAL ADVICE. "
    "This report is generated automatically from lockfile/SBOM metadata and SPDX boolean expressions "
    "for engineering triage, M&A preparation, and EU Cyber Resilience Act (Regulation (EU) 2024/2847 Art. 13) "
    "technical documentation readiness. It does not constitute legal advice or a formal legal opinion. "
    "Consult qualified legal counsel before commercial distribution, M&A warranties, or CE-marking declarations."
)

# ---------------------------------------------------------------------------
# 1. Severity Taxonomy & Policy Models
# ---------------------------------------------------------------------------

SEVERITY_RANK: Dict[str, int] = {
    "PASS": 0,
    "REVIEW_LOW": 1,
    "REVIEW_MEDIUM": 2,
    "REVIEW_HIGH": 3,
    "BLOCK_CRITICAL": 4,
}

SEVERITY_ALIASES: Dict[str, str] = {
    "PASS": "PASS",
    "ALLOW": "PASS",
    "OK": "PASS",
    "INFO": "PASS",
    "REVIEW_LOW": "REVIEW_LOW",
    "LOW": "REVIEW_LOW",
    "WARN_LOW": "REVIEW_LOW",
    "REVIEW_MEDIUM": "REVIEW_MEDIUM",
    "MEDIUM": "REVIEW_MEDIUM",
    "WARN": "REVIEW_MEDIUM",
    "REVIEW_HIGH": "REVIEW_HIGH",
    "HIGH": "REVIEW_HIGH",
    "BLOCK_PROD": "REVIEW_HIGH",
    "BLOCK_CRITICAL": "BLOCK_CRITICAL",
    "CRITICAL": "BLOCK_CRITICAL",
    "BLOCK": "BLOCK_CRITICAL",
    "DENY": "BLOCK_CRITICAL",
}

CRITICAL_PREFIXES = (
    "AGPL-", "GNU AGPL", "SSPL-", "GPL-1.0", "GPL-2.0", "GPL-3.0",
    "CPAL-1.0", "OSL-3.0", "EUPL-1.", "COMMONS-CLAUSE",
)

HIGH_RISK_PREFIXES = (
    "BUSL-", "ELASTIC-2.0", "FSL-", "BSL-1.1", "CC-BY-NC", "CC-BY-ND",
    "CC-BY-SA", "SLEEPYCAT", "PROPRIETARY", "CUSTOM", "COMMERCIAL",
    "MONGO", "RSALV2", "SERVER-SIDE",
)

UNKNOWN_TOKENS: Set[str] = {
    "", "NOASSERTION", "NONE", "UNKNOWN", "UNLICENSED", "UNSPECIFIED",
}

UNPINNED_VERSION_MARKERS: Set[str] = {
    "", "0.0.0-unpinned", "0.0.0-spec", "unknown", "none", "*", "latest",
}

WEAK_COPYLEFT_PREFIXES = (
    "LGPL-", "MPL-", "EPL-", "CDDL-", "CPL-", "MS-RL", "APSL-", "OFSL-", "CECILL-C",
)

PERMISSIVE_EXACT: Set[str] = {
    "MIT", "MIT-0", "MIT-CMU", "APACHE-2.0", "BSD-2-CLAUSE", "BSD-3-CLAUSE",
    "BSD-3-CLAUSE-CLEAR", "BSD-1-CLAUSE", "BSD-0-CLAUSE", "ISC", "0BSD", "UNLICENSE", "CC0-1.0",
    "WTFPL", "ZLIB", "PYTHON-2.0", "PSF-2.0", "BLUEOAK-1.0.0",
    "ARTISTIC-2.0", "BSL-1.0", "CC-BY-4.0", "CC-BY-3.0", "MS-PL",
    "AFL-2.1", "UPL-1.0", "POSTGRESQL", "JSON", "OPENSSL", "NCSA",
    "BZIP2-1.0.6", "LIBPNG", "UNICODE-DFS-2016", "UNICODE-3.0", "HPND",
    "W3C", "X11", "SGI-B-2.0",
}

SAFE_GPL_EXCEPTIONS: Set[str] = {
    "CLASSPATH-EXCEPTION-2.0",
    "GCC-EXCEPTION-3.1",
    "AUTOCONF-EXCEPTION-3.0",
    "AUTOCONF-EXCEPTION-2.0",
    "BISON-EXCEPTION-2.2",
    "FONT-EXCEPTION-2.0",
    "LIBTOOL-EXCEPTION",
    "LLVM-EXCEPTION",
    "OPENJDK-ASSEMBLY-EXCEPTION-1.0",
}


def normalize_severity(val: str) -> str:
    key = val.strip().upper()
    if key not in SEVERITY_ALIASES:
        raise ValueError(f"Unsupported severity/action value: {val!r}")
    return SEVERITY_ALIASES[key]


@dataclass
class AllowlistRule:
    id: str
    pattern: str
    ecosystem: Optional[str] = None
    licenses: List[str] = field(default_factory=list)
    justification: str = ""
    approved_by: str = ""
    ticket: str = ""
    expires_on: Optional[str] = None  # YYYY-MM-DD

    def is_expired(self, as_of: Optional[date] = None) -> bool:
        if not self.expires_on:
            return False
        ref = as_of or datetime.now(timezone.utc).date()
        try:
            exp = date.fromisoformat(self.expires_on)
        except ValueError:
            return True
        return ref > exp


@dataclass
class PolicyConfig:
    org: str = "default-org"
    description: str = "Default LicenseGate CRA Policy"
    fail_on_severities: Set[str] = field(default_factory=lambda: {"BLOCK_CRITICAL"})
    fail_on_prod_severities: Set[str] = field(default_factory=lambda: {"REVIEW_HIGH"})
    fail_on_baseline_debt: bool = False
    fail_on_license_regression: bool = True
    fail_on_cra_incomplete: bool = False
    include_dev_dependencies: bool = True
    license_overrides: Dict[str, str] = field(default_factory=dict)
    allowlist: List[AllowlistRule] = field(default_factory=list)
    supplier_name: str = "Customer Org (Zero-Egress Runner)"
    author_name: str = "LicenseGate CRA Compliance Engine"
    author_email: str = "compliance@licensegate.dev"
    author_url: str = "https://licensegate.dev"
    min_hash_coverage_pct: float = 95.0
    regulation: str = "Regulation (EU) 2024/2847 (Cyber Resilience Act) — Art. 13 & Annex I Part II"
    guideline: str = "BSI TR-03183-2 v2.1 (CycloneDX 1.6)"

    def lookup_override(self, expr_or_id: str) -> Optional[str]:
        if not self.license_overrides:
            return None
        return self.license_overrides.get(expr_or_id.strip().upper())

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PolicyConfig":
        enf = data.get("enforcement") or {}
        cra = data.get("cra") or {}
        raw_overrides = data.get("license_overrides") or {}
        overrides = {str(k).strip().upper(): normalize_severity(str(v)) for k, v in raw_overrides.items()}

        rules: List[AllowlistRule] = []
        for idx, r in enumerate(data.get("allowlist") or []):
            if not isinstance(r, dict) or not r.get("pattern"):
                continue
            rules.append(
                AllowlistRule(
                    id=str(r.get("id") or f"ALLOW-{idx + 1:03d}"),
                    pattern=str(r["pattern"]),
                    ecosystem=(str(r["ecosystem"]).lower() if r.get("ecosystem") else None),
                    licenses=[str(x) for x in (r.get("licenses") or [])],
                    justification=str(r.get("justification") or ""),
                    approved_by=str(r.get("approved_by") or ""),
                    ticket=str(r.get("ticket") or ""),
                    expires_on=(str(r["expires_on"]) if r.get("expires_on") else None),
                )
            )

        fail_sev = {normalize_severity(s) for s in enf.get("fail_on_severities", ["BLOCK_CRITICAL"])}
        fail_prod = {normalize_severity(s) for s in enf.get("fail_on_prod_severities", ["REVIEW_HIGH"])}

        return cls(
            org=str(data.get("org") or "default-org"),
            description=str(data.get("description") or "LicenseGate CRA Policy"),
            fail_on_severities=fail_sev,
            fail_on_prod_severities=fail_prod,
            fail_on_baseline_debt=bool(enf.get("fail_on_baseline_debt", False)),
            fail_on_license_regression=bool(enf.get("fail_on_license_regression", True)),
            fail_on_cra_incomplete=bool(enf.get("fail_on_cra_incomplete", False)),
            include_dev_dependencies=bool(enf.get("include_dev_dependencies", True)),
            license_overrides=overrides,
            allowlist=rules,
            supplier_name=str(cra.get("supplier_name") or "Customer Org (Zero-Egress Runner)"),
            author_name=str(cra.get("author_name") or "LicenseGate CRA Compliance Engine"),
            author_email=str(cra.get("author_email") or "compliance@licensegate.dev"),
            author_url=str(cra.get("author_url") or "https://licensegate.dev"),
            min_hash_coverage_pct=float(cra.get("min_hash_coverage_pct", 95.0)),
            regulation=str(
                cra.get("regulation")
                or "Regulation (EU) 2024/2847 (Cyber Resilience Act) — Art. 13 & Annex I Part II"
            ),
            guideline=str(cra.get("guideline") or "BSI TR-03183-2 v2.1 (CycloneDX 1.6)"),
        )


def _parse_minimal_yaml(text: str) -> Dict[str, Any]:
    """Zero-dependency YAML subset parser for simple key/value/list policy files."""
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    lines = [
        ln.rstrip()
        for ln in text.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]

    def parse_scalar(val: str) -> Any:
        v = val.strip()
        if not v:
            return ""
        if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
            return v[1:-1]
        if v.startswith("[") and v.endswith("]"):
            inner = v[1:-1].strip()
            if not inner:
                return []
            return [parse_scalar(x) for x in inner.split(",")]
        low = v.lower()
        if low == "true":
            return True
        if low == "false":
            return False
        if low in ("null", "none", "~"):
            return None
        try:
            return int(v)
        except ValueError:
            pass
        try:
            return float(v)
        except ValueError:
            pass
        return v

    root: Dict[str, Any] = {}
    stack: List[Tuple[int, Any]] = [(-1, root)]
    i = 0
    while i < len(lines):
        ln = lines[i]
        indent = len(ln) - len(ln.lstrip(" "))
        content = ln.strip()

        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]

        if content.startswith("- "):
            item_text = content[2:].strip()
            if not isinstance(parent, list):
                i += 1
                continue
            if ":" in item_text and not item_text.startswith(("'", '"')):
                k, v = item_text.split(":", 1)
                obj: Dict[str, Any] = {k.strip(): parse_scalar(v) if v.strip() else {}}
                parent.append(obj)
                stack.append((indent, obj))
            else:
                parent.append(parse_scalar(item_text))
        elif ":" in content:
            k, v = content.split(":", 1)
            key = k.strip().strip('"').strip("'")
            val_str = v.strip()
            if val_str:
                if isinstance(parent, dict):
                    parent[key] = parse_scalar(val_str)
            else:
                next_is_list = (
                    i + 1 < len(lines)
                    and lines[i + 1].lstrip().startswith("- ")
                    and (len(lines[i + 1]) - len(lines[i + 1].lstrip(" "))) > indent
                )
                container: Any = [] if next_is_list else {}
                if isinstance(parent, dict):
                    parent[key] = container
                stack.append((indent, container))
        i += 1
    return root


def load_policy(path: Optional[Union[str, Path]]) -> PolicyConfig:
    if path is None:
        return PolicyConfig()
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in (".yml", ".yaml"):
        data = _parse_minimal_yaml(text)
    else:
        data = json.loads(text)
    return PolicyConfig.from_dict(data)


# ---------------------------------------------------------------------------
# 2. Recursive-Descent SPDX Expression AST Parser & Evaluator
# ---------------------------------------------------------------------------

class SPDXParseError(ValueError):
    """Raised on malformed SPDX boolean expressions."""


@dataclass(frozen=True)
class SPDXNode:
    def to_dict(self) -> Dict[str, Any]:
        raise NotImplementedError


@dataclass(frozen=True)
class LicenseIdNode(SPDXNode):
    license_id: str
    or_later: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {"type": "LICENSE", "id": self.license_id, "or_later": self.or_later}


@dataclass(frozen=True)
class WithNode(SPDXNode):
    license_node: LicenseIdNode
    exception_id: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": "WITH",
            "license": self.license_node.to_dict(),
            "exception": self.exception_id,
        }


@dataclass(frozen=True)
class AndNode(SPDXNode):
    left: SPDXNode
    right: SPDXNode

    def to_dict(self) -> Dict[str, Any]:
        return {"type": "AND", "left": self.left.to_dict(), "right": self.right.to_dict()}


@dataclass(frozen=True)
class OrNode(SPDXNode):
    left: SPDXNode
    right: SPDXNode

    def to_dict(self) -> Dict[str, Any]:
        return {"type": "OR", "left": self.left.to_dict(), "right": self.right.to_dict()}


@dataclass(frozen=True)
class ParseErrorNode(SPDXNode):
    raw: str
    error: str

    def to_dict(self) -> Dict[str, Any]:
        return {"type": "PARSE_ERROR", "raw": self.raw, "error": self.error}


@dataclass
class LicenseEval:
    raw: str
    severity: str
    chosen_license: str
    reason: str
    flags: List[str] = field(default_factory=list)
    ast: Optional[Dict[str, Any]] = None


def normalize_spdx(raw: Optional[str]) -> str:
    if not raw or not isinstance(raw, str):
        return "NOASSERTION"
    s = raw.strip()
    if not s:
        return "NOASSERTION"
    if s.upper().startswith("SEE LICENSE IN "):
        return "NOASSERTION"

    legacy_map = {
        "APACHE 2.0": "Apache-2.0",
        "APACHE-2": "Apache-2.0",
        "APACHE2": "Apache-2.0",
        "APACHE LICENSE 2.0": "Apache-2.0",
        "APACHE SOFTWARE LICENSE": "Apache-2.0",
        "MIT LICENSE": "MIT",
        "MIT*": "MIT",
        "BSD": "BSD-3-Clause",
        "BSD LICENSE": "BSD-3-Clause",
        "BSD2": "BSD-2-Clause",
        "BSD3": "BSD-3-Clause",
        "PUBLIC DOMAIN": "CC0-1.0",
        "GPLV3": "GPL-3.0-only",
        "GPLV2": "GPL-2.0-only",
        "AGPLV3": "AGPL-3.0-only",
        "LGPLV3": "LGPL-3.0-only",
        "LGPLV2.1": "LGPL-2.1-only",
        "MPL 2.0": "MPL-2.0",
    }
    if s.upper() in legacy_map:
        return legacy_map[s.upper()]

    if " / " in s and "://" not in s:
        s = re.sub(r"\s+/\s+", " OR ", s)
    return s


@dataclass(frozen=True)
class _Token:
    kind: str
    value: str
    pos: int


def _lex_spdx(expr: str) -> List[_Token]:
    tokens: List[_Token] = []
    pattern = re.compile(r"(\()|(\))|(\s+)|([A-Za-z0-9._:+/-]+)|(\S)")
    for m in pattern.finditer(expr):
        pos = m.start()
        if m.group(3):
            continue
        if m.group(1):
            tokens.append(_Token("LPAREN", "(", pos))
        elif m.group(2):
            tokens.append(_Token("RPAREN", ")", pos))
        elif m.group(4):
            val = m.group(4)
            up = val.upper()
            if up in ("AND", "OR", "WITH"):
                tokens.append(_Token(up, up, pos))
            else:
                tokens.append(_Token("IDENT", val, pos))
        else:
            raise SPDXParseError(f"Unexpected character {m.group(5)!r} at index {pos}")
    tokens.append(_Token("EOF", "", len(expr)))
    return tokens


class SPDXParser:
    """Recursive-descent SPDX 2.3/3.0 expression parser: () > WITH > AND > OR."""

    def __init__(self, tokens: List[_Token]):
        self.tokens = tokens
        self.idx = 0

    def _peek(self) -> _Token:
        return self.tokens[self.idx]

    def _advance(self) -> _Token:
        tok = self.tokens[self.idx]
        self.idx += 1
        return tok

    def parse(self) -> SPDXNode:
        if self._peek().kind == "EOF":
            raise SPDXParseError("Empty SPDX expression")
        node = self._parse_or()
        if self._peek().kind != "EOF":
            tok = self._peek()
            raise SPDXParseError(f"Unexpected trailing token {tok.value!r} at index {tok.pos}")
        return node

    def _parse_or(self) -> SPDXNode:
        left = self._parse_and()
        while self._peek().kind == "OR":
            self._advance()
            right = self._parse_and()
            left = OrNode(left=left, right=right)
        return left

    def _parse_and(self) -> SPDXNode:
        left = self._parse_primary()
        while self._peek().kind == "AND":
            self._advance()
            right = self._parse_primary()
            left = AndNode(left=left, right=right)
        return left

    def _parse_primary(self) -> SPDXNode:
        tok = self._peek()
        if tok.kind == "LPAREN":
            self._advance()
            inner = self._parse_or()
            if self._peek().kind != "RPAREN":
                raise SPDXParseError(f"Unclosed '(' starting at index {tok.pos}")
            self._advance()
            return inner
        if tok.kind == "IDENT":
            self._advance()
            raw_id = tok.value
            or_later = raw_id.endswith("+")
            lic_id = raw_id[:-1] if or_later else raw_id
            lic_node = LicenseIdNode(license_id=lic_id, or_later=or_later)
            if self._peek().kind == "WITH":
                self._advance()
                exc_tok = self._peek()
                if exc_tok.kind != "IDENT":
                    raise SPDXParseError(f"Expected exception identifier after WITH at index {exc_tok.pos}")
                self._advance()
                return WithNode(license_node=lic_node, exception_id=exc_tok.value)
            return lic_node
        raise SPDXParseError(f"Expected license identifier or '(' at index {tok.pos}, got {tok.kind} ({tok.value!r})")


def parse_spdx_ast(expr: str) -> SPDXNode:
    norm = normalize_spdx(expr)
    try:
        tokens = _lex_spdx(norm)
        return SPDXParser(tokens).parse()
    except SPDXParseError as exc:
        return ParseErrorNode(raw=norm, error=str(exc))


def _classify_license_id_base(node: LicenseIdNode) -> LicenseEval:
    raw_id = f"{node.license_id}+" if node.or_later else node.license_id
    up = node.license_id.upper()

    if up in UNKNOWN_TOKENS:
        return LicenseEval(
            raw=raw_id,
            severity="REVIEW_HIGH",
            chosen_license="NOASSERTION",
            reason="Missing or unasserted license (NOASSERTION) — M&A/EU CRA provenance blocker",
            flags=["UNKNOWN_LICENSE"],
            ast=node.to_dict(),
        )

    if up in PERMISSIVE_EXACT or up.startswith("BSD-"):
        return LicenseEval(
            raw=raw_id,
            severity="PASS",
            chosen_license=raw_id,
            reason="Permissive OSS license",
            flags=[],
            ast=node.to_dict(),
        )

    for pref in CRITICAL_PREFIXES:
        if up.startswith(pref):
            tag = (
                "NETWORK_COPYLEFT_AGPL"
                if up.startswith(("AGPL", "GNU AGPL"))
                else ("SOURCE_AVAILABLE_SSPL" if up.startswith("SSPL") else "STRONG_COPYLEFT_GPL")
            )
            return LicenseEval(
                raw=raw_id,
                severity="BLOCK_CRITICAL",
                chosen_license=raw_id,
                reason=f"Critical contamination risk ({tag}): requires source disclosure or commercial buyout",
                flags=[tag],
                ast=node.to_dict(),
            )

    for pref in HIGH_RISK_PREFIXES:
        if up.startswith(pref):
            return LicenseEval(
                raw=raw_id,
                severity="REVIEW_HIGH",
                chosen_license=raw_id,
                reason=f"Source-available / commercial-use restriction ({raw_id}): legal review required",
                flags=["SOURCE_AVAILABLE_RESTRICTION"],
                ast=node.to_dict(),
            )

    for pref in WEAK_COPYLEFT_PREFIXES:
        if up.startswith(pref):
            return LicenseEval(
                raw=raw_id,
                severity="REVIEW_MEDIUM",
                chosen_license=raw_id,
                reason=f"Weak copyleft ({raw_id}): verify dynamic linking isolation and attribution notices",
                flags=["WEAK_COPYLEFT"],
                ast=node.to_dict(),
            )

    return LicenseEval(
        raw=raw_id,
        severity="REVIEW_HIGH",
        chosen_license=raw_id,
        reason=f"Unclassified custom/rare SPDX license ({raw_id}) — manual legal review required",
        flags=["UNCLASSIFIED_LICENSE"],
        ast=node.to_dict(),
    )


def _classify_license_id(node: LicenseIdNode, policy: PolicyConfig) -> LicenseEval:
    raw_id = f"{node.license_id}+" if node.or_later else node.license_id
    up = node.license_id.upper()
    full_up = raw_id.upper()
    base = _classify_license_id_base(node)

    override = policy.lookup_override(full_up) or policy.lookup_override(up)
    if override is not None:
        return LicenseEval(
            raw=base.raw,
            severity=override,
            chosen_license=base.chosen_license,
            reason=f"{base.reason} [Org Policy: {override}]",
            flags=list(dict.fromkeys(base.flags + ["POLICY_OVERRIDE"])),
            ast=base.ast,
        )
    return base


def evaluate_spdx_ast(node: SPDXNode, policy: Optional[PolicyConfig] = None) -> LicenseEval:
    pol = policy or PolicyConfig()

    if isinstance(node, ParseErrorNode):
        return LicenseEval(
            raw=node.raw,
            severity="REVIEW_HIGH",
            chosen_license="NOASSERTION",
            reason=f"Malformed SPDX expression ({node.error}) — manual legal inspection required",
            flags=["SPDX_PARSE_ERROR"],
            ast=node.to_dict(),
        )

    if isinstance(node, LicenseIdNode):
        return _classify_license_id(node, pol)

    if isinstance(node, WithNode):
        base_str = f"{node.license_node.license_id}+" if node.license_node.or_later else node.license_node.license_id
        full_str = f"{base_str} WITH {node.exception_id}"
        base_up = node.license_node.license_id.upper()
        exc_up = node.exception_id.upper()

        if exc_up in SAFE_GPL_EXCEPTIONS and base_up.startswith(("GPL-", "LGPL-")):
            base_with_eval = LicenseEval(
                raw=full_str,
                severity="REVIEW_LOW",
                chosen_license=full_str,
                reason=f"Copyleft with recognized linking/runtime exception ({node.exception_id}); verify boundary",
                flags=["COPYLEFT_WITH_EXCEPTION"],
                ast=node.to_dict(),
            )
        else:
            base_eval = _classify_license_id(node.license_node, pol)
            base_with_eval = LicenseEval(
                raw=full_str,
                severity=base_eval.severity,
                chosen_license=full_str,
                reason=f"{base_eval.reason} (unrecognized exception: {node.exception_id})",
                flags=list(dict.fromkeys(base_eval.flags + ["CUSTOM_EXCEPTION"])),
                ast=node.to_dict(),
            )

        override = pol.lookup_override(full_str)
        if override is not None:
            return LicenseEval(
                raw=full_str,
                severity=override,
                chosen_license=full_str,
                reason=f"{base_with_eval.reason} [Org Policy: {override}]",
                flags=list(dict.fromkeys(base_with_eval.flags + ["POLICY_OVERRIDE"])),
                ast=node.to_dict(),
            )
        return base_with_eval

    if isinstance(node, OrNode):
        left_ev = evaluate_spdx_ast(node.left, pol)
        right_ev = evaluate_spdx_ast(node.right, pol)
        if SEVERITY_RANK[right_ev.severity] < SEVERITY_RANK[left_ev.severity]:
            chosen, other = right_ev, left_ev
        else:
            chosen, other = left_ev, right_ev
        extra = ["DUAL_LICENSE_ELECTED"] if other.severity != chosen.severity else []
        flags = list(dict.fromkeys(chosen.flags + extra))
        return LicenseEval(
            raw=f"({left_ev.raw} OR {right_ev.raw})",
            severity=chosen.severity,
            chosen_license=chosen.chosen_license,
            reason=(
                f"Dual-licensed OR: elected '{chosen.chosen_license}' ({chosen.severity}); "
                f"avoided '{other.chosen_license}' ({other.severity})"
            ),
            flags=flags,
            ast=node.to_dict(),
        )

    if isinstance(node, AndNode):
        left_ev = evaluate_spdx_ast(node.left, pol)
        right_ev = evaluate_spdx_ast(node.right, pol)
        worst = right_ev if SEVERITY_RANK[right_ev.severity] > SEVERITY_RANK[left_ev.severity] else left_ev
        flags = list(dict.fromkeys(left_ev.flags + right_ev.flags + ["CONJUNCTIVE_AND"]))
        return LicenseEval(
            raw=f"({left_ev.raw} AND {right_ev.raw})",
            severity=worst.severity,
            chosen_license=f"{left_ev.chosen_license} AND {right_ev.chosen_license}",
            reason=f"Conjunctive AND requires all obligations: dominated by '{worst.chosen_license}' ({worst.severity})",
            flags=flags,
            ast=node.to_dict(),
        )

    raise TypeError(f"Unsupported SPDX AST node: {type(node)}")


def evaluate_spdx_expression(raw: Optional[str], policy: Optional[PolicyConfig] = None) -> LicenseEval:
    norm = normalize_spdx(raw)
    pol = policy or PolicyConfig()
    ast = parse_spdx_ast(norm)
    ev = evaluate_spdx_ast(ast, pol)
    ev.raw = norm
    whole_override = pol.lookup_override(norm)
    if whole_override is not None and "POLICY_OVERRIDE" not in ev.flags:
        return LicenseEval(
            raw=norm,
            severity=whole_override,
            chosen_license=ev.chosen_license,
            reason=f"{ev.reason} [Org Policy: {whole_override}]",
            flags=list(dict.fromkeys(ev.flags + ["POLICY_OVERRIDE"])),
            ast=ast.to_dict(),
        )
    return ev


# ---------------------------------------------------------------------------
# 3. Built-In Zero-Egress Offline License Catalogs (PyPI / Cargo / Go)
# ---------------------------------------------------------------------------

DEFAULT_PYPI_LICENSES: Dict[str, str] = {
    "fastapi": "MIT",
    "starlette": "BSD-3-Clause",
    "pydantic": "MIT",
    "pydantic-core": "MIT",
    "uvicorn": "BSD-3-Clause",
    "httpx": "BSD-3-Clause",
    "requests": "Apache-2.0",
    "urllib3": "MIT",
    "certifi": "MPL-2.0",
    "idna": "BSD-3-Clause",
    "charset-normalizer": "MIT",
    "chardet": "LGPL-2.1-only",
    "numpy": "BSD-3-Clause",
    "pandas": "BSD-3-Clause",
    "scipy": "BSD-3-Clause",
    "django": "BSD-3-Clause",
    "flask": "BSD-3-Clause",
    "werkzeug": "BSD-3-Clause",
    "jinja2": "BSD-3-Clause",
    "sqlalchemy": "MIT",
    "psycopg2-binary": "LGPL-3.0-only",
    "redis": "MIT",
    "celery": "BSD-3-Clause",
    "boto3": "Apache-2.0",
    "botocore": "Apache-2.0",
    "openai": "Apache-2.0",
    "anthropic": "MIT",
    "pytest": "MIT",
    "click": "BSD-3-Clause",
    "pyyaml": "MIT",
    "cryptography": "Apache-2.0 OR BSD-3-Clause",
    "pillow": "MIT-CMU",
    "pymupdf": "AGPL-3.0-only",
    "fitz": "AGPL-3.0-only",
    "minio": "AGPL-3.0-only",
    "mysql-connector-python": "GPL-2.0-only",
    "pygobject": "LGPL-2.1-or-later",
    "unstructured": "Apache-2.0",
    "langchain": "MIT",
    "tiktoken": "MIT",
}

DEFAULT_CARGO_LICENSES: Dict[str, str] = {
    "serde": "MIT OR Apache-2.0",
    "serde_json": "MIT OR Apache-2.0",
    "serde_derive": "MIT OR Apache-2.0",
    "tokio": "MIT",
    "reqwest": "MIT OR Apache-2.0",
    "axum": "MIT",
    "hyper": "MIT",
    "clap": "MIT OR Apache-2.0",
    "anyhow": "MIT OR Apache-2.0",
    "thiserror": "MIT OR Apache-2.0",
    "rand": "MIT OR Apache-2.0",
    "regex": "MIT OR Apache-2.0",
    "chrono": "MIT OR Apache-2.0",
    "uuid": "Apache-2.0 OR MIT",
    "tracing": "MIT",
    "log": "MIT OR Apache-2.0",
    "openssl": "Apache-2.0",
    "ring": "ISC AND MIT AND OpenSSL",
    "sqlx": "MIT OR Apache-2.0",
    "surrealdb": "BSL-1.1",
}

DEFAULT_GO_LICENSES: Dict[str, str] = {
    "github.com/gin-gonic/gin": "MIT",
    "github.com/stretchr/testify": "MIT",
    "github.com/google/uuid": "BSD-3-Clause",
    "github.com/prometheus/client_golang": "Apache-2.0",
    "github.com/spf13/cobra": "Apache-2.0",
    "github.com/spf13/viper": "MIT",
    "github.com/jackc/pgx": "MIT",
    "github.com/redis/go-redis": "BSD-2-Clause",
    "github.com/gorilla/mux": "BSD-3-Clause",
    "github.com/labstack/echo": "MIT",
    "go.uber.org/zap": "MIT",
    "golang.org/x/crypto": "BSD-3-Clause",
    "golang.org/x/net": "BSD-3-Clause",
    "golang.org/x/sys": "BSD-3-Clause",
    "golang.org/x/text": "BSD-3-Clause",
    "golang.org/x/sync": "BSD-3-Clause",
    "google.golang.org/grpc": "Apache-2.0",
    "google.golang.org/protobuf": "BSD-3-Clause",
    "github.com/minio/minio": "AGPL-3.0-only",
    "github.com/minio/minio-go": "Apache-2.0",
    "github.com/cockroachdb/cockroach": "BUSL-1.1",
    "github.com/hashicorp/vault": "BSL-1.1",
    "github.com/hashicorp/terraform": "BSL-1.1",
    "github.com/elastic/elasticsearch": "SSPL-1.0 OR Elastic-2.0",
    "github.com/elastic/go-elasticsearch": "Apache-2.0",
}


# ---------------------------------------------------------------------------
# 4. Component Model, Allowlist Application & Multi-Ecosystem Parsers
# ---------------------------------------------------------------------------

@dataclass
class Component:
    ecosystem: str           # npm | pypi | cargo | golang | cyclonedx | ...
    name: str
    version: str
    purl: str
    bom_ref: str
    raw_license: str
    raw_license_original: str
    license_eval: LicenseEval
    scope: str               # required | optional
    is_direct: bool
    depth_path: str
    hashes: List[Dict[str, str]] = field(default_factory=list)
    depends_on: List[str] = field(default_factory=list)
    resolved_url: str = ""
    declared_supplier: Optional[Dict[str, Any]] = None
    source_format: str = "lockfile"  # "lockfile" | "cyclonedx"
    allowlisted: bool = False
    allowlist_rule_id: Optional[str] = None
    allowlist_justification: Optional[str] = None
    allowlist_approved_by: Optional[str] = None
    allowlist_expires_on: Optional[str] = None
    original_severity: Optional[str] = None


def apply_policy_allowlist(
    components: List[Component],
    policy: PolicyConfig,
    as_of: Optional[date] = None,
) -> List[Dict[str, Any]]:
    expired_events: List[Dict[str, Any]] = []
    for c in components:
        c.original_severity = c.license_eval.severity
        if c.license_eval.severity == "PASS":
            continue
        for rule in policy.allowlist:
            if rule.ecosystem and rule.ecosystem.lower() != c.ecosystem.lower():
                continue
            if not fnmatch.fnmatchcase(c.name, rule.pattern):
                continue
            if rule.licenses:
                allowed_lics = {x.strip().upper() for x in rule.licenses}
                if (
                    c.raw_license.upper() not in allowed_lics
                    and c.raw_license_original.upper() not in allowed_lics
                ):
                    continue
            if rule.is_expired(as_of=as_of):
                if "ALLOWLIST_EXPIRED" not in c.license_eval.flags:
                    c.license_eval.flags.append("ALLOWLIST_EXPIRED")
                c.license_eval.reason += f" [Allowlist rule {rule.id} EXPIRED on {rule.expires_on}]"
                expired_events.append(
                    {
                        "rule_id": rule.id,
                        "package": f"{c.name}@{c.version}",
                        "expires_on": rule.expires_on,
                    }
                )
                continue
            c.allowlisted = True
            c.allowlist_rule_id = rule.id
            c.allowlist_justification = rule.justification
            c.allowlist_approved_by = rule.approved_by
            c.allowlist_expires_on = rule.expires_on
            c.license_eval = LicenseEval(
                raw=c.raw_license,
                severity="PASS",
                chosen_license=c.license_eval.chosen_license,
                reason=(
                    f"Allowlisted by org rule {rule.id} ({rule.justification}; "
                    f"approved by {rule.approved_by or 'policy'}, expires {rule.expires_on or 'never'})"
                ),
                flags=list(dict.fromkeys(c.license_eval.flags + ["ORG_ALLOWLISTED"])),
                ast=c.license_eval.ast,
            )
            break
    return expired_events


def sri_to_cdx_hash(integrity: str) -> List[Dict[str, str]]:
    if not integrity or "-" not in integrity:
        return []
    hashes: List[Dict[str, str]] = []
    algo_map = {"sha512": "SHA-512", "sha256": "SHA-256", "sha384": "SHA-384", "sha1": "SHA-1"}
    for part in integrity.split():
        if "-" not in part:
            continue
        algo_raw, b64val = part.split("-", 1)
        algo = algo_map.get(algo_raw.lower())
        if not algo:
            continue
        try:
            raw_bytes = base64.b64decode(b64val, validate=True)
            hashes.append({"alg": algo, "content": binascii.hexlify(raw_bytes).decode("ascii")})
        except Exception:
            pass
    return hashes


def make_npm_purl(name: str, version: str) -> str:
    if name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        return f"pkg:npm/{quote(scope, safe='')}/{quote(pkg, safe='')}@{quote(version, safe='')}"
    return f"pkg:npm/{quote(name, safe='')}@{quote(version, safe='')}"


def _extract_npm_license_raw(info: Dict[str, Any]) -> str:
    lic_field = info.get("license")
    if lic_field is None and "licenses" in info:
        lics = info.get("licenses")
        if isinstance(lics, list):
            lic_names = [x.get("type", "") if isinstance(x, dict) else str(x) for x in lics]
            lic_field = " OR ".join([x for x in lic_names if x])
    if isinstance(lic_field, dict):
        lic_field = lic_field.get("type")
    if isinstance(lic_field, str) and lic_field.strip():
        return lic_field.strip()
    return "NOASSERTION"


def parse_npm_package_lock(
    lock_data: Dict[str, Any],
    policy: Optional[PolicyConfig] = None,
) -> Tuple[Dict[str, Any], List[Component]]:
    pol = policy or PolicyConfig()
    packages = lock_data.get("packages")

    if isinstance(packages, dict) and packages:
        root_meta = packages.get("", {})
        root_name = root_meta.get("name") or lock_data.get("name") or "unknown-npm-project"
        root_ver = root_meta.get("version") or lock_data.get("version") or "0.0.0"
        direct_prod = set((root_meta.get("dependencies") or {}).keys())
        direct_dev = set((root_meta.get("devDependencies") or {}).keys())
        direct_opt = set((root_meta.get("optionalDependencies") or {}).keys())
        direct_all = direct_prod | direct_dev | direct_opt

        path_to_comp: Dict[str, Component] = {}
        name_to_top_ref: Dict[str, str] = {}

        for pkg_path, info in packages.items():
            if pkg_path == "" or not isinstance(info, dict):
                continue
            parts = pkg_path.split("node_modules/")
            pkg_name = info.get("name") or parts[-1]
            version = str(info.get("version") or "")
            purl = make_npm_purl(pkg_name, version) if version else ""
            is_nested = len(parts) > 2
            base_ref = purl or f"npm:{pkg_name}:{pkg_path}"
            bom_ref = base_ref if not is_nested else f"{base_ref}#nested-{hashlib.sha1(pkg_path.encode('utf-8')).hexdigest()[:6]}"

            orig_lic = _extract_npm_license_raw(info)
            norm_lic = normalize_spdx(orig_lic)
            ev = evaluate_spdx_expression(norm_lic, pol)

            is_dev = bool(info.get("dev") or info.get("devOptional"))
            scope = "optional" if is_dev else "required"
            is_direct = (not is_nested) and (pkg_name in direct_all)
            depth_path = " -> ".join(["root"] + [p.rstrip("/") for p in parts[1:]])

            comp = Component(
                ecosystem="npm",
                name=pkg_name,
                version=version,
                purl=purl,
                bom_ref=bom_ref,
                raw_license=norm_lic,
                raw_license_original=orig_lic,
                license_eval=ev,
                scope=scope,
                is_direct=is_direct,
                depth_path=depth_path,
                hashes=sri_to_cdx_hash(info.get("integrity") or ""),
                resolved_url=str(info.get("resolved") or ""),
                source_format="lockfile",
            )
            path_to_comp[pkg_path] = comp
            if not is_nested:
                name_to_top_ref[pkg_name] = bom_ref

        for pkg_path, comp in path_to_comp.items():
            info = packages[pkg_path]
            deps = list((info.get("dependencies") or {}).keys()) + list((info.get("optionalDependencies") or {}).keys())
            refs = []
            for dep in deps:
                nested_path = f"{pkg_path}/node_modules/{dep}"
                if nested_path in path_to_comp:
                    refs.append(path_to_comp[nested_path].bom_ref)
                elif dep in name_to_top_ref:
                    refs.append(name_to_top_ref[dep])
            comp.depends_on = sorted(set(refs))

        root_info = {
            "name": root_name,
            "version": root_ver,
            "purl": make_npm_purl(root_name, root_ver),
            "direct_refs": sorted({name_to_top_ref[d] for d in direct_all if d in name_to_top_ref}),
        }
        return root_info, list(path_to_comp.values())

    # Fallback: npm lockfile v1
    root_name = lock_data.get("name") or "unknown-npm-project"
    root_ver = lock_data.get("version") or "0.0.0"
    comps: List[Component] = []

    def walk_v1(dep_map: Dict[str, Any], chain: List[str]) -> List[str]:
        child_refs: List[str] = []
        for name, info in (dep_map or {}).items():
            if not isinstance(info, dict):
                continue
            ver = str(info.get("version") or "")
            purl = make_npm_purl(name, ver) if ver else ""
            full_chain = chain + [name]
            base_ref = purl or f"npm:{name}"
            bom_ref = base_ref if len(chain) == 1 else f"{base_ref}#v1-{hashlib.sha1('->'.join(full_chain).encode()).hexdigest()[:6]}"
            orig_lic = _extract_npm_license_raw(info)
            norm_lic = normalize_spdx(orig_lic)
            ev = evaluate_spdx_expression(norm_lic, pol)
            nested_refs = walk_v1(info.get("dependencies") or {}, full_chain)
            comp = Component(
                ecosystem="npm",
                name=name,
                version=ver,
                purl=purl,
                bom_ref=bom_ref,
                raw_license=norm_lic,
                raw_license_original=orig_lic,
                license_eval=ev,
                scope="optional" if info.get("dev") else "required",
                is_direct=(len(chain) == 1),
                depth_path=" -> ".join(full_chain),
                hashes=sri_to_cdx_hash(info.get("integrity") or ""),
                depends_on=sorted(set(nested_refs)),
                resolved_url=str(info.get("resolved") or ""),
                source_format="lockfile",
            )
            comps.append(comp)
            child_refs.append(bom_ref)
        return child_refs

    direct_refs = walk_v1(lock_data.get("dependencies") or {}, ["root"])
    return {
        "name": root_name,
        "version": root_ver,
        "purl": make_npm_purl(root_name, root_ver),
        "direct_refs": sorted(set(direct_refs)),
    }, comps


def _pep503_normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _lookup_pypi_license(name: str, license_lookup: Dict[str, str]) -> str:
    norm = _pep503_normalize(name)
    for k_map in (license_lookup, DEFAULT_PYPI_LICENSES):
        if name.lower() in k_map:
            return k_map[name.lower()]
        if norm in k_map:
            return k_map[norm]
        if k_map is license_lookup:
            for k, v in k_map.items():
                if _pep503_normalize(k) == norm:
                    return v
    return "NOASSERTION"


def parse_python_requirements(
    req_text: str,
    license_lookup: Optional[Dict[str, str]] = None,
    project_name: str = "python-service",
    policy: Optional[PolicyConfig] = None,
) -> Tuple[Dict[str, Any], List[Component]]:
    pol = policy or PolicyConfig()
    lmap = license_lookup or {}
    comps: List[Component] = []
    cleaned = re.sub(r"\\\s*\r?\n", " ", req_text)

    for line in cleaned.splitlines():
        ln = line.strip()
        if not ln or ln.startswith("#") or ln.startswith("-"):
            continue
        inline_lic_m = re.search(r"#\s*license\s*:\s*([^\r\n]+)$", ln, flags=re.I)
        inline_lic = inline_lic_m.group(1).strip() if inline_lic_m else None

        hashes: List[Dict[str, str]] = []
        for h in re.findall(r"--hash=sha256:([a-fA-F0-9]{64})", ln):
            hashes.append({"alg": "SHA-256", "content": h.lower()})
        for h in re.findall(r"--hash=sha512:([a-fA-F0-9]{128})", ln):
            hashes.append({"alg": "SHA-512", "content": h.lower()})

        spec = re.split(r"\s+--|\s+#", ln, maxsplit=1)[0].strip()
        spec = spec.split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:(===|==|~=|>=|<=|!=|>|<)\s*([A-Za-z0-9_.*+!-]+))?", spec)
        if not m:
            continue
        name = m.group(1)
        ver = (m.group(3) or "0.0.0-unpinned").rstrip(",")
        norm_name = _pep503_normalize(name)
        purl = f"pkg:pypi/{quote(norm_name, safe='')}@{quote(ver, safe='')}"
        orig_lic = inline_lic or _lookup_pypi_license(name, lmap)
        norm_lic = normalize_spdx(orig_lic)
        ev = evaluate_spdx_expression(norm_lic, pol)

        comps.append(
            Component(
                ecosystem="pypi",
                name=name,
                version=ver,
                purl=purl,
                bom_ref=purl,
                raw_license=norm_lic,
                raw_license_original=orig_lic,
                license_eval=ev,
                scope="required",
                is_direct=True,
                depth_path=f"root -> {name}",
                hashes=hashes,
                source_format="lockfile",
            )
        )

    root_info = {
        "name": project_name,
        "version": "1.0.0",
        "purl": f"pkg:pypi/{quote(_pep503_normalize(project_name), safe='')}@1.0.0",
        "direct_refs": [c.bom_ref for c in comps],
    }
    return root_info, comps


def parse_python_pyproject(
    toml_text: str,
    license_lookup: Optional[Dict[str, str]] = None,
    policy: Optional[PolicyConfig] = None,
) -> Tuple[Dict[str, Any], List[Component]]:
    pol = policy or PolicyConfig()
    lmap = license_lookup or {}
    data = tomllib.loads(toml_text)

    proj = data.get("project") or {}
    poetry = (data.get("tool") or {}).get("poetry") or {}
    root_name = str(proj.get("name") or poetry.get("name") or "python-project")
    root_ver = str(proj.get("version") or poetry.get("version") or "0.0.0")

    comps: List[Component] = []
    seen: Set[str] = set()

    def add_pep508(spec_str: str, scope: str) -> None:
        cleaned = spec_str.split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:(===|==|~=|>=|<=|!=|>|<)\s*([A-Za-z0-9_.*+!-]+))?", cleaned)
        if not m:
            return
        name = m.group(1)
        ver = (m.group(3) or "0.0.0-spec").rstrip(",")
        norm_name = _pep503_normalize(name)
        key = f"{norm_name}@{ver}"
        if key in seen:
            return
        seen.add(key)
        purl = f"pkg:pypi/{quote(norm_name, safe='')}@{quote(ver, safe='')}"
        orig_lic = _lookup_pypi_license(name, lmap)
        norm_lic = normalize_spdx(orig_lic)
        ev = evaluate_spdx_expression(norm_lic, pol)
        comps.append(
            Component(
                ecosystem="pypi",
                name=name,
                version=ver,
                purl=purl,
                bom_ref=purl,
                raw_license=norm_lic,
                raw_license_original=orig_lic,
                license_eval=ev,
                scope=scope,
                is_direct=True,
                depth_path=f"root -> {name}",
                source_format="lockfile",
            )
        )

    for dep in proj.get("dependencies") or []:
        if isinstance(dep, str):
            add_pep508(dep, "required")

    for _grp, deps in (proj.get("optional-dependencies") or {}).items():
        if isinstance(deps, list):
            for dep in deps:
                if isinstance(dep, str):
                    add_pep508(dep, "optional")

    for name, spec in (poetry.get("dependencies") or {}).items():
        if name.lower() == "python":
            continue
        ver = spec if isinstance(spec, str) else (spec.get("version", "0.0.0") if isinstance(spec, dict) else "0.0.0")
        ver_clean = re.sub(r"^[\^~>=<!\s]+", "", str(ver)) or "0.0.0"
        add_pep508(f"{name}=={ver_clean}", "required")

    for _gname, gbody in (poetry.get("group") or {}).items():
        if isinstance(gbody, dict):
            for name, spec in (gbody.get("dependencies") or {}).items():
                ver = spec if isinstance(spec, str) else (spec.get("version", "0.0.0") if isinstance(spec, dict) else "0.0.0")
                ver_clean = re.sub(r"^[\^~>=<!\s]+", "", str(ver)) or "0.0.0"
                add_pep508(f"{name}=={ver_clean}", "optional")

    root_info = {
        "name": root_name,
        "version": root_ver,
        "purl": f"pkg:pypi/{quote(_pep503_normalize(root_name), safe='')}@{quote(root_ver, safe='')}",
        "direct_refs": [c.bom_ref for c in comps],
    }
    return root_info, comps


def parse_cargo_lock(
    cargo_text: str,
    license_lookup: Optional[Dict[str, str]] = None,
    project_name: Optional[str] = None,
    policy: Optional[PolicyConfig] = None,
) -> Tuple[Dict[str, Any], List[Component]]:
    pol = policy or PolicyConfig()
    lmap = license_lookup or {}
    parsed = tomllib.loads(cargo_text)
    pkg_entries = parsed.get("package") or []

    roots: List[Dict[str, Any]] = []
    deps_pkgs: List[Dict[str, Any]] = []
    for entry in pkg_entries:
        if not isinstance(entry, dict) or not entry.get("name"):
            continue
        is_root = (
            (project_name and entry["name"] == project_name)
            or (not entry.get("source") and not entry.get("checksum") and not project_name)
        )
        if is_root and not roots:
            roots.append(entry)
        else:
            deps_pkgs.append(entry)

    root_entry = roots[0] if roots else {"name": project_name or "rust-workspace", "version": "1.0.0", "dependencies": []}
    root_name = str(root_entry.get("name"))
    root_ver = str(root_entry.get("version") or "1.0.0")

    def parse_dep_spec(spec: str) -> Tuple[str, Optional[str]]:
        parts = spec.split()
        if len(parts) >= 2:
            return parts[0], parts[1]
        return parts[0], None

    comps: List[Component] = []
    name_ver_to_comp: Dict[Tuple[str, str], Component] = {}
    name_to_comps: Dict[str, List[Component]] = {}
    raw_deps_by_ref: Dict[str, List[Tuple[str, Optional[str]]]] = {}

    for entry in deps_pkgs:
        name = str(entry["name"])
        ver = str(entry.get("version") or "0.0.0")
        purl = f"pkg:cargo/{quote(name, safe='')}@{quote(ver, safe='')}"
        chk = entry.get("checksum")
        hashes = [{"alg": "SHA-256", "content": str(chk).lower()}] if chk else []
        orig_lic = lmap.get(name) or DEFAULT_CARGO_LICENSES.get(name) or "NOASSERTION"
        norm_lic = normalize_spdx(orig_lic)
        ev = evaluate_spdx_expression(norm_lic, pol)
        comp = Component(
            ecosystem="cargo",
            name=name,
            version=ver,
            purl=purl,
            bom_ref=purl,
            raw_license=norm_lic,
            raw_license_original=orig_lic,
            license_eval=ev,
            scope="required",
            is_direct=False,
            depth_path=f"root -> ... -> {name}",
            hashes=hashes,
            resolved_url=str(entry.get("source") or ""),
            source_format="lockfile",
        )
        comps.append(comp)
        name_ver_to_comp[(name, ver)] = comp
        name_to_comps.setdefault(name, []).append(comp)
        raw_deps_by_ref[purl] = [parse_dep_spec(str(d)) for d in (entry.get("dependencies") or [])]

    def resolve_dep(dname: str, dver: Optional[str]) -> Optional[Component]:
        if dver and (dname, dver) in name_ver_to_comp:
            return name_ver_to_comp[(dname, dver)]
        cands = name_to_comps.get(dname)
        return cands[0] if cands else None

    root_direct_specs = [parse_dep_spec(str(d)) for d in (root_entry.get("dependencies") or [])]
    direct_comps: List[Component] = []
    for dname, dver in root_direct_specs:
        target = resolve_dep(dname, dver)
        if target:
            target.is_direct = True
            direct_comps.append(target)

    ref_to_comp = {c.bom_ref: c for c in comps}
    for c in comps:
        resolved_refs = []
        for dname, dver in raw_deps_by_ref.get(c.bom_ref, []):
            target = resolve_dep(dname, dver)
            if target:
                resolved_refs.append(target.bom_ref)
        c.depends_on = sorted(set(resolved_refs))

    queue: deque[Tuple[Component, List[str]]] = deque()
    visited: Set[str] = set()
    for dc in direct_comps:
        dc.depth_path = f"root -> {dc.name}"
        visited.add(dc.bom_ref)
        queue.append((dc, ["root", dc.name]))
    while queue:
        curr, chain = queue.popleft()
        for child_ref in curr.depends_on:
            if child_ref not in visited and child_ref in ref_to_comp:
                child = ref_to_comp[child_ref]
                visited.add(child_ref)
                new_chain = chain + [child.name]
                child.depth_path = " -> ".join(new_chain)
                queue.append((child, new_chain))

    root_info = {
        "name": root_name,
        "version": root_ver,
        "purl": f"pkg:cargo/{quote(root_name, safe='')}@{quote(root_ver, safe='')}",
        "direct_refs": sorted({c.bom_ref for c in direct_comps}),
    }
    return root_info, comps


def _parse_go_sum_hashes(go_sum_text: str) -> Dict[Tuple[str, str], List[Dict[str, str]]]:
    result: Dict[Tuple[str, str], List[Dict[str, str]]] = {}
    for line in go_sum_text.splitlines():
        parts = line.strip().split()
        if len(parts) < 3:
            continue
        mod, ver_raw, hval = parts[0], parts[1], parts[2]
        is_mod_only = ver_raw.endswith("/go.mod")
        ver = ver_raw[:-7] if is_mod_only else ver_raw
        if not hval.startswith("h1:"):
            continue
        try:
            raw_bytes = base64.b64decode(hval[3:], validate=True)
            hex_digest = binascii.hexlify(raw_bytes).decode("ascii")
        except Exception:
            continue
        key = (mod, ver)
        if key not in result or not is_mod_only:
            result[key] = [{"alg": "SHA-256", "content": hex_digest}]
    return result


def _lookup_go_license(mod_path: str, license_lookup: Dict[str, str]) -> str:
    stripped = re.sub(r"/v\d+$", "", mod_path)
    for mapping in (license_lookup, DEFAULT_GO_LICENSES):
        if mod_path in mapping:
            return mapping[mod_path]
        if stripped in mapping:
            return mapping[stripped]
        for k, v in mapping.items():
            if mod_path.startswith(k + "/"):
                return v
    return "NOASSERTION"


def parse_go_mod(
    gomod_text: str,
    license_lookup: Optional[Dict[str, str]] = None,
    go_sum_text: Optional[str] = None,
    policy: Optional[PolicyConfig] = None,
) -> Tuple[Dict[str, Any], List[Component]]:
    pol = policy or PolicyConfig()
    lmap = license_lookup or {}
    sum_hashes = _parse_go_sum_hashes(go_sum_text) if go_sum_text else {}

    module_name = "go-service"
    go_ver = "1.22"
    in_require_block = False
    requires: List[Tuple[str, str, bool]] = []

    for raw_line in gomod_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        is_indirect = "// indirect" in line
        code_part = line.split("//", 1)[0].strip()
        if not code_part:
            continue

        m_mod = re.match(r"^module\s+([^\s]+)", code_part)
        if m_mod:
            module_name = m_mod.group(1).strip('"')
            continue

        m_go = re.match(r"^go\s+([0-9.]+)", code_part)
        if m_go:
            go_ver = m_go.group(1)
            continue

        if re.match(r"^require\s*\($", code_part):
            in_require_block = True
            continue
        if in_require_block and code_part == ")":
            in_require_block = False
            continue

        if in_require_block:
            parts = code_part.split()
            if len(parts) >= 2:
                requires.append((parts[0].strip('"'), parts[1], is_indirect))
        elif code_part.startswith("require "):
            rest = code_part[len("require "):].strip()
            parts = rest.split()
            if len(parts) >= 2:
                requires.append((parts[0].strip('"'), parts[1], is_indirect))

    comps: List[Component] = []
    direct_refs: List[str] = []
    seen: Set[str] = set()

    for mod, ver, is_indirect in requires:
        purl = f"pkg:golang/{mod}@{quote(ver, safe='')}"
        if purl in seen:
            continue
        seen.add(purl)
        orig_lic = _lookup_go_license(mod, lmap)
        norm_lic = normalize_spdx(orig_lic)
        ev = evaluate_spdx_expression(norm_lic, pol)
        hashes = sum_hashes.get((mod, ver), [])
        is_direct = not is_indirect
        comp = Component(
            ecosystem="golang",
            name=mod,
            version=ver,
            purl=purl,
            bom_ref=purl,
            raw_license=norm_lic,
            raw_license_original=orig_lic,
            license_eval=ev,
            scope="required",
            is_direct=is_direct,
            depth_path=f"root -> {mod}" if is_direct else f"root -> (indirect) -> {mod}",
            hashes=hashes,
            source_format="lockfile",
        )
        comps.append(comp)
        if is_direct:
            direct_refs.append(purl)

    root_info = {
        "name": module_name,
        "version": f"go{go_ver}",
        "purl": f"pkg:golang/{module_name}@0.0.0",
        "direct_refs": sorted(set(direct_refs)),
    }
    return root_info, comps


def _extract_cdx_component_license(comp_dict: Dict[str, Any]) -> str:
    lics = comp_dict.get("licenses")
    if not isinstance(lics, list) or not lics:
        return "NOASSERTION"
    parts: List[str] = []
    for entry in lics:
        if not isinstance(entry, dict):
            continue
        if isinstance(entry.get("expression"), str) and entry["expression"].strip():
            parts.append(entry["expression"].strip())
        elif isinstance(entry.get("license"), dict):
            lic_obj = entry["license"]
            val = lic_obj.get("id") or lic_obj.get("name")
            if isinstance(val, str) and val.strip():
                parts.append(val.strip())
    if not parts:
        return "NOASSERTION"
    if len(parts) == 1:
        return parts[0]
    return " AND ".join(f"({p})" if (" " in p and not (p.startswith("(") and p.endswith(")"))) else p for p in parts)


def _ecosystem_from_purl(purl: str) -> str:
    if not purl or not purl.startswith("pkg:"):
        return "cyclonedx"
    m = re.match(r"^pkg:([a-zA-Z0-9.+_-]+)/", purl)
    return m.group(1).lower() if m else "cyclonedx"


def parse_cyclonedx_json(
    cdx_data: Dict[str, Any],
    policy: Optional[PolicyConfig] = None,
) -> Tuple[Dict[str, Any], List[Component]]:
    """
    Parse an existing CycloneDX (1.4 / 1.5 / 1.6) JSON SBOM for license risk auditing
    AND EU CRA (Regulation (EU) 2024/2847 Art. 13) completeness validation.
    Preserves missing supplier/purl/version states accurately so CRA completeness gaps are caught.
    """
    pol = policy or PolicyConfig()
    meta = cdx_data.get("metadata") or {}
    root_comp = meta.get("component") or {}
    root_name = str(root_comp.get("name") or "cyclonedx-application")
    root_ver = str(root_comp.get("version") or "1.0.0")
    root_purl = str(root_comp.get("purl") or f"pkg:generic/{quote(root_name, safe='')}@{quote(root_ver, safe='')}")
    root_ref = str(root_comp.get("bom-ref") or root_purl)

    raw_components: List[Dict[str, Any]] = []

    def collect_nested(items: Any) -> None:
        if not isinstance(items, list):
            return
        for it in items:
            if isinstance(it, dict):
                raw_components.append(it)
                if it.get("components"):
                    collect_nested(it.get("components"))

    collect_nested(cdx_data.get("components") or [])

    dep_map: Dict[str, List[str]] = {}
    for dep_entry in cdx_data.get("dependencies") or []:
        if isinstance(dep_entry, dict) and dep_entry.get("ref"):
            dep_map[str(dep_entry["ref"])] = [str(x) for x in (dep_entry.get("dependsOn") or [])]

    direct_refs_set = set(dep_map.get(root_ref) or dep_map.get(root_purl) or [])

    comps: List[Component] = []
    ref_to_comp: Dict[str, Component] = {}

    for idx, entry in enumerate(raw_components):
        name = str(entry.get("name") or f"unnamed-component-{idx}")
        version = str(entry.get("version") or "").strip()
        purl = str(entry.get("purl") or "").strip()
        bom_ref = str(entry.get("bom-ref") or purl or f"cdx-comp-{idx}:{name}@{version or 'missing'}")
        eco = _ecosystem_from_purl(purl)

        orig_lic = _extract_cdx_component_license(entry)
        norm_lic = normalize_spdx(orig_lic)
        ev = evaluate_spdx_expression(norm_lic, pol)

        raw_sup = entry.get("supplier")
        declared_sup = (
            copy.deepcopy(raw_sup)
            if isinstance(raw_sup, dict) and str(raw_sup.get("name") or "").strip()
            else None
        )

        hashes: List[Dict[str, str]] = []
        for h in entry.get("hashes") or []:
            if isinstance(h, dict) and h.get("alg") and h.get("content"):
                hashes.append({"alg": str(h["alg"]).upper(), "content": str(h["content"]).lower()})

        scope_raw = str(entry.get("scope") or "required").lower()
        scope = "optional" if scope_raw in ("optional", "excluded") else "required"
        is_direct = (bom_ref in direct_refs_set) if direct_refs_set else True

        resolved_url = ""
        for ext in entry.get("externalReferences") or []:
            if isinstance(ext, dict) and ext.get("url"):
                resolved_url = str(ext["url"])
                break

        comp = Component(
            ecosystem=eco,
            name=name,
            version=version,
            purl=purl,
            bom_ref=bom_ref,
            raw_license=norm_lic,
            raw_license_original=orig_lic,
            license_eval=ev,
            scope=scope,
            is_direct=is_direct,
            depth_path=f"root -> {name}" if is_direct else f"root -> ... -> {name}",
            hashes=hashes,
            depends_on=sorted(set(dep_map.get(bom_ref, []))),
            resolved_url=resolved_url,
            declared_supplier=declared_sup,
            source_format="cyclonedx",
        )
        comps.append(comp)
        ref_to_comp[bom_ref] = comp

    # BFS shortest provenance paths if dependency graph was provided
    if direct_refs_set:
        queue: deque[Tuple[Component, List[str]]] = deque()
        visited: Set[str] = set()
        for dref in sorted(direct_refs_set):
            if dref in ref_to_comp:
                dc = ref_to_comp[dref]
                dc.is_direct = True
                dc.depth_path = f"root -> {dc.name}"
                visited.add(dref)
                queue.append((dc, ["root", dc.name]))
        while queue:
            curr, chain = queue.popleft()
            for child_ref in curr.depends_on:
                if child_ref not in visited and child_ref in ref_to_comp:
                    child = ref_to_comp[child_ref]
                    visited.add(child_ref)
                    new_chain = chain + [child.name]
                    child.depth_path = " -> ".join(new_chain)
                    queue.append((child, new_chain))

    root_info = {
        "name": root_name,
        "version": root_ver,
        "purl": root_purl,
        "direct_refs": sorted(direct_refs_set) if direct_refs_set else [c.bom_ref for c in comps],
    }
    return root_info, comps


def detect_ecosystem(filename: str, content: Optional[str] = None) -> str:
    name = Path(filename).name.lower()
    if name.endswith(".json"):
        if content:
            try:
                parsed = json.loads(content)
                if isinstance(parsed, dict) and str(parsed.get("bomFormat", "")).lower() == "cyclonedx":
                    return "cyclonedx"
            except json.JSONDecodeError:
                pass
        if "cdx" in name or "sbom" in name or "cyclonedx" in name:
            return "cyclonedx"
        return "npm"
    if name == "pyproject.toml":
        return "pyproject"
    if name.endswith(".txt") or "requirements" in name:
        return "pypi"
    if name == "cargo.lock" or name.endswith(".lock"):
        return "cargo"
    if name == "go.mod" or name.endswith(".mod"):
        return "golang"
    raise ValueError(f"Cannot auto-detect ecosystem for file: {filename}. Specify ecosystem explicitly.")


def parse_lockfile_content(
    content: Union[str, Dict[str, Any]],
    filename: str = "package-lock.json",
    ecosystem: str = "auto",
    policy: Optional[PolicyConfig] = None,
    license_lookup: Optional[Dict[str, str]] = None,
    go_sum_text: Optional[str] = None,
) -> Tuple[Dict[str, Any], List[Component]]:
    """Parse lockfile or CycloneDX JSON directly from memory (zero disk writes, read-only container safe)."""
    if isinstance(content, dict):
        if ecosystem == "auto":
            eco = "cyclonedx" if str(content.get("bomFormat", "")).lower() == "cyclonedx" else "npm"
        else:
            eco = ecosystem.lower()
        if eco == "cyclonedx":
            return parse_cyclonedx_json(content, policy=policy)
        if eco == "npm":
            return parse_npm_package_lock(content, policy=policy)
        text = json.dumps(content)
    else:
        text = str(content)
        eco = detect_ecosystem(filename, content=text) if ecosystem == "auto" else ecosystem.lower()

    if eco in ("cyclonedx", "cdx", "sbom"):
        return parse_cyclonedx_json(json.loads(text), policy=policy)
    if eco == "npm":
        parsed = json.loads(text)
        if isinstance(parsed, dict) and str(parsed.get("bomFormat", "")).lower() == "cyclonedx":
            return parse_cyclonedx_json(parsed, policy=policy)
        return parse_npm_package_lock(parsed, policy=policy)
    if eco in ("pypi", "python", "requirements"):
        return parse_python_requirements(
            text,
            license_lookup=license_lookup,
            project_name=Path(filename).stem or "python-service",
            policy=policy,
        )
    if eco == "pyproject":
        return parse_python_pyproject(text, license_lookup=license_lookup, policy=policy)
    if eco in ("cargo", "rust"):
        return parse_cargo_lock(text, license_lookup=license_lookup, policy=policy)
    if eco in ("go", "golang"):
        return parse_go_mod(text, license_lookup=license_lookup, go_sum_text=go_sum_text, policy=policy)
    raise ValueError(f"Unsupported ecosystem: {eco}")


def parse_lockfile(
    path: Union[str, Path],
    ecosystem: str = "auto",
    policy: Optional[PolicyConfig] = None,
    license_lookup: Optional[Dict[str, str]] = None,
    go_sum_path: Optional[Union[str, Path]] = None,
) -> Tuple[Dict[str, Any], List[Component]]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    sum_text: Optional[str] = None
    if go_sum_path and Path(go_sum_path).exists():
        sum_text = Path(go_sum_path).read_text(encoding="utf-8")
    elif (p.parent / "go.sum").exists():
        sum_text = (p.parent / "go.sum").read_text(encoding="utf-8")
    return parse_lockfile_content(
        content=text,
        filename=p.name,
        ecosystem=ecosystem,
        policy=policy,
        license_lookup=license_lookup,
        go_sum_text=sum_text,
    )


# ---------------------------------------------------------------------------
# 5. EU CRA (Regulation (EU) 2024/2847 Art. 13) Completeness Auditor
# ---------------------------------------------------------------------------

def audit_cra_completeness(components: List[Component]) -> Dict[str, Any]:
    """
    Audit EU Cyber Resilience Act (Regulation (EU) 2024/2847 Art. 13 & Annex I Part II)
    and BSI TR-03183-2 v2.1 SBOM metadata completeness:
      - Missing component supplier (for CycloneDX inputs without declared supplier)
      - Missing / invalid Package URL (purl)
      - Missing / unpinned component version
      - Missing / unasserted SPDX license (NOASSERTION / parse error)
      - Missing cryptographic hash digests
    """
    missing_supplier: List[str] = []
    missing_purl: List[str] = []
    missing_version: List[str] = []
    missing_license: List[str] = []
    missing_hash: List[str] = []
    inferred_supplier_count = 0
    issues: List[Dict[str, Any]] = []

    for c in components:
        label = f"{c.name}@{c.version or 'MISSING_VERSION'}"

        # Supplier check: CycloneDX input components MUST declare supplier; lockfiles infer deterministically
        if c.source_format == "cyclonedx":
            if not c.declared_supplier or not str(c.declared_supplier.get("name") or "").strip():
                missing_supplier.append(label)
                issues.append(
                    {
                        "code": "CRA-ART13-MISSING-SUPPLIER",
                        "field": "supplier",
                        "severity": "warning",
                        "package": label,
                        "message": f"Component '{c.name}' is missing required EU CRA / BSI TR-03183-2 'supplier.name'.",
                    }
                )
        else:
            inferred_supplier_count += 1

        # PURL check
        if not c.purl or not c.purl.startswith("pkg:"):
            missing_purl.append(label)
            issues.append(
                {
                    "code": "CRA-ART13-MISSING-PURL",
                    "field": "purl",
                    "severity": "warning",
                    "package": label,
                    "message": f"Component '{c.name}' is missing a valid Package URL (pkg:...).",
                }
            )

        # Version check
        if not c.version or c.version.strip().lower() in UNPINNED_VERSION_MARKERS:
            missing_version.append(label)
            issues.append(
                {
                    "code": "CRA-ART13-MISSING-VERSION",
                    "field": "version",
                    "severity": "warning",
                    "package": label,
                    "message": f"Component '{c.name}' has missing or unpinned version ({c.version!r}).",
                }
            )

        # SPDX license completeness check (skip allowlisted commercial packages)
        if not c.allowlisted and (
            c.raw_license.upper() in UNKNOWN_TOKENS
            or "SPDX_PARSE_ERROR" in c.license_eval.flags
        ):
            missing_license.append(label)
            issues.append(
                {
                    "code": "CRA-ART13-MISSING-LICENSE",
                    "field": "license",
                    "severity": "warning",
                    "package": label,
                    "message": f"Component '{label}' lacks a verifiable SPDX license expression ({c.raw_license}).",
                }
            )

        # Cryptographic hash check
        if not c.hashes:
            missing_hash.append(label)

    total = max(len(components), 1)
    present_supplier_ratio = 1.0 - (len(missing_supplier) / total)
    present_purl_ratio = 1.0 - (len(missing_purl) / total)
    present_ver_ratio = 1.0 - (len(missing_version) / total)
    present_lic_ratio = 1.0 - (len(missing_license) / total)
    present_hash_ratio = 1.0 - (len(missing_hash) / total)

    completeness_score = round(
        100.0
        * (
            0.25 * present_supplier_ratio
            + 0.25 * present_purl_ratio
            + 0.20 * present_ver_ratio
            + 0.15 * present_lic_ratio
            + 0.15 * present_hash_ratio
        ),
        1,
    ) if components else 100.0

    art13_complete = (
        len(missing_supplier) == 0
        and len(missing_purl) == 0
        and len(missing_version) == 0
        and len(missing_license) == 0
    )

    return {
        "regulation": "Regulation (EU) 2024/2847 (Cyber Resilience Act) Art. 13 & Annex I Part II",
        "guideline": "BSI TR-03183-2 v2.1",
        "total_components": len(components),
        "inferred_supplier_count": inferred_supplier_count,
        "missing_supplier_count": len(missing_supplier),
        "missing_purl_count": len(missing_purl),
        "missing_version_count": len(missing_version),
        "missing_license_count": len(missing_license),
        "missing_hash_count": len(missing_hash),
        "missing_supplier_packages": missing_supplier,
        "missing_purl_packages": missing_purl,
        "missing_version_packages": missing_version,
        "missing_license_packages": missing_license,
        "missing_hash_packages": missing_hash,
        "issues": issues,
        "completeness_score": completeness_score,
        "art13_metadata_complete": art13_complete,
    }


# ---------------------------------------------------------------------------
# 6. EU CRA CycloneDX 1.6 SBOM Generator & Tamper-Evident Attestation
# ---------------------------------------------------------------------------

OFFICIAL_SPDX_LICENSE_IDS: Dict[str, str] = {
    x.upper(): x
    for x in (
        "MIT", "MIT-0", "MIT-CMU", "Apache-2.0", "BSD-1-Clause", "BSD-2-Clause",
        "BSD-3-Clause", "BSD-3-Clause-Clear", "0BSD", "ISC", "Unlicense", "CC0-1.0",
        "WTFPL", "Zlib", "Python-2.0", "PSF-2.0", "BlueOak-1.0.0", "Artistic-2.0",
        "BSL-1.0", "CC-BY-4.0", "CC-BY-3.0", "CC-BY-NC-4.0", "CC-BY-ND-4.0",
        "CC-BY-SA-4.0", "MS-PL", "MS-RL", "AFL-2.1", "UPL-1.0", "PostgreSQL",
        "JSON", "OpenSSL", "NCSA", "bzip2-1.0.6", "Libpng", "Unicode-DFS-2016",
        "Unicode-3.0", "HPND", "W3C", "X11", "SGI-B-2.0", "GPL-1.0-only",
        "GPL-1.0-or-later", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only",
        "GPL-3.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later", "LGPL-2.0-only",
        "LGPL-2.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only",
        "LGPL-3.0-or-later", "MPL-2.0", "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CDDL-1.1",
        "CPL-1.0", "CPAL-1.0", "OSL-3.0", "EUPL-1.1", "EUPL-1.2", "BUSL-1.1",
        "Elastic-2.0", "Sleepycat", "FSL-1.1-MIT", "FSL-1.1-Apache-2.0", "CeCILL-C",
    )
}

OFFICIAL_SPDX_EXCEPTION_IDS: Dict[str, str] = {
    x.upper(): x
    for x in (
        "Classpath-exception-2.0", "GCC-exception-3.1", "Autoconf-exception-3.0",
        "Autoconf-exception-2.0", "Bison-exception-2.2", "Font-exception-2.0",
        "Libtool-exception", "LLVM-exception", "OpenJDK-assembly-exception-1.0",
    )
}

KNOWN_NPM_SCOPE_SUPPLIERS: Dict[str, Dict[str, Any]] = {
    "@forge": {"name": "Atlassian Forge (@forge)", "url": ["https://developer.atlassian.com/platform/forge/"]},
    "@atlaskit": {"name": "Atlassian (@atlaskit)", "url": ["https://atlassian.design/"]},
    "@babel": {"name": "Babel Maintainers (@babel)", "url": ["https://babeljs.io/"]},
    "@types": {"name": "DefinitelyTyped (@types)", "url": ["https://github.com/DefinitelyTyped/DefinitelyTyped"]},
    "@aws-sdk": {"name": "Amazon Web Services (@aws-sdk)", "url": ["https://aws.amazon.com/"]},
    "@smithy": {"name": "Amazon Web Services Smithy (@smithy)", "url": ["https://smithy.io/"]},
    "@eslint": {"name": "ESLint Maintainers (@eslint)", "url": ["https://eslint.org/"]},
    "@typescript-eslint": {"name": "TypeScript ESLint (@typescript-eslint)", "url": ["https://typescript-eslint.io/"]},
    "@testing-library": {"name": "Testing Library (@testing-library)", "url": ["https://testing-library.com/"]},
    "@jest": {"name": "Jest Maintainers (@jest)", "url": ["https://jestjs.io/"]},
}


def _ast_is_strict_spdx(node: SPDXNode) -> bool:
    if isinstance(node, ParseErrorNode):
        return False
    if isinstance(node, LicenseIdNode):
        return node.license_id.upper() in OFFICIAL_SPDX_LICENSE_IDS
    if isinstance(node, WithNode):
        return (
            _ast_is_strict_spdx(node.license_node)
            and node.exception_id.upper() in OFFICIAL_SPDX_EXCEPTION_IDS
        )
    if isinstance(node, (AndNode, OrNode)):
        return _ast_is_strict_spdx(node.left) and _ast_is_strict_spdx(node.right)
    return False


def format_cdx_licenses(raw_license: str) -> List[Dict[str, Any]]:
    ast = parse_spdx_ast(raw_license)
    if isinstance(ast, LicenseIdNode) and not ast.or_later:
        canon = OFFICIAL_SPDX_LICENSE_IDS.get(ast.license_id.upper())
        if canon is not None:
            return [{"license": {"id": canon}}]
        return [{"license": {"name": raw_license}}]
    if _ast_is_strict_spdx(ast):
        return [{"expression": raw_license}]
    return [{"license": {"name": raw_license}}]


def infer_component_supplier(comp: Component) -> Dict[str, Any]:
    if comp.declared_supplier and str(comp.declared_supplier.get("name") or "").strip():
        return copy.deepcopy(comp.declared_supplier)

    eco = comp.ecosystem.lower()
    if eco == "npm":
        if comp.name.startswith("@") and "/" in comp.name:
            scope = comp.name.split("/", 1)[0]
            if scope in KNOWN_NPM_SCOPE_SUPPLIERS:
                return copy.deepcopy(KNOWN_NPM_SCOPE_SUPPLIERS[scope])
            return {
                "name": f"npm scope {scope}",
                "url": [f"https://www.npmjs.com/package/{comp.name}"],
            }
        host = ""
        if comp.resolved_url:
            try:
                host = urlparse(comp.resolved_url).netloc
            except Exception:
                host = ""
        if host and host != "registry.npmjs.org":
            return {"name": f"npm private registry ({host}) — {comp.name}", "url": [f"https://{host}"]}
        return {
            "name": f"npm registry maintainer ({comp.name})",
            "url": [f"https://www.npmjs.com/package/{comp.name}"],
        }

    if eco == "pypi":
        norm = _pep503_normalize(comp.name)
        return {
            "name": f"PyPI maintainer ({comp.name})",
            "url": [f"https://pypi.org/project/{norm}/"],
        }

    if eco == "cargo":
        return {
            "name": f"crates.io maintainer ({comp.name})",
            "url": [f"https://crates.io/crates/{comp.name}"],
        }

    if eco == "golang":
        parts = comp.name.split("/")
        if len(parts) >= 2 and parts[0] in ("github.com", "gitlab.com", "bitbucket.org"):
            org_ns = f"{parts[0]}/{parts[1]}"
            return {"name": f"Go module maintainer ({org_ns})", "url": [f"https://{org_ns}"]}
        if comp.name.startswith("golang.org/x/"):
            return {"name": "Go Authors (golang.org/x)", "url": [f"https://pkg.go.dev/{comp.name}"]}
        return {
            "name": f"Go module maintainer ({parts[0]})",
            "url": [f"https://pkg.go.dev/{comp.name}"],
        }

    return {"name": f"{comp.ecosystem} maintainer ({comp.name})"}


def classify_bsi_sha512_compliance(
    components: List[Component],
    min_hash_coverage_pct: float = 95.0,
) -> Dict[str, Any]:
    total = max(len(components), 1)
    with_hashes = sum(1 for c in components if c.hashes)
    with_sha512 = sum(1 for c in components if any(h["alg"] == "SHA-512" for h in c.hashes))
    with_sha256 = sum(1 for c in components if any(h["alg"] == "SHA-256" for h in c.hashes))
    hash_cov = round(100.0 * with_hashes / total, 1) if components else 0.0
    sha512_cov = round(100.0 * with_sha512 / total, 1) if components else 0.0
    sha256_cov = round(100.0 * with_sha256 / total, 1) if components else 0.0

    if components and sha512_cov >= min_hash_coverage_pct:
        status = "FULL_BSI_SHA512"
        compliant = True
        note = (
            "Full BSI TR-03183-2 v2.1 SHA-512 integrity coverage satisfied directly from "
            "lockfile cryptographic SRI digests."
        )
    elif with_sha256 > 0:
        status = "PARTIAL_HASH_SHA256_ONLY"
        compliant = False
        note = (
            "Lockfile supplies SHA-256 digests only; BSI TR-03183-2 v2.1 mandates SHA-512 for EU CRA "
            "technical files. Enable CI wheel/crate/module artifact SHA-512 hashing before CE-marking submission."
        )
    else:
        status = "MISSING_HASHES"
        compliant = False
        note = (
            "No cryptographic hashes present in manifest. Generate a pinned lockfile and enable CI "
            "wheel/crate/module artifact SHA-512 hashing to satisfy BSI TR-03183-2 v2.1."
        )

    return {
        "status": status,
        "bsi_sha512_compliant": compliant,
        "hash_coverage_pct": hash_cov,
        "sha512_coverage_pct": sha512_cov,
        "sha256_coverage_pct": sha256_cov,
        "with_hashes": with_hashes,
        "with_sha512": with_sha512,
        "with_sha256": with_sha256,
        "remediation_note": note,
    }


def compute_sbom_attestation_digest(sbom: Dict[str, Any]) -> str:
    cleaned = copy.deepcopy(sbom)
    meta_props = (cleaned.get("metadata") or {}).get("properties") or []
    cleaned["metadata"]["properties"] = [
        p for p in meta_props if p.get("name") != "licensegate:sbom-sha256-attestation"
    ]
    canonical = json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_sbom_attestation(sbom: Dict[str, Any]) -> Tuple[bool, str, str]:
    meta_props = (sbom.get("metadata") or {}).get("properties") or []
    embedded = ""
    for p in meta_props:
        if p.get("name") == "licensegate:sbom-sha256-attestation":
            embedded = str(p.get("value") or "")
            break
    recomputed = compute_sbom_attestation_digest(sbom)
    return (bool(embedded) and hmac.compare_digest(embedded, recomputed), embedded, recomputed)


def build_cyclonedx_1_6(
    root_info: Dict[str, Any],
    components: List[Component],
    policy: Optional[PolicyConfig] = None,
    deterministic_serial: bool = False,
    license_result: Optional[LicenseVerifyResult] = None,
    cra_completeness: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], str]:
    pol = policy or PolicyConfig()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    root_ref = root_info["purl"]

    bsi_hash = classify_bsi_sha512_compliance(components, min_hash_coverage_pct=pol.min_hash_coverage_pct)
    cra_audit = cra_completeness if cra_completeness is not None else audit_cra_completeness(components)

    cdx_components: List[Dict[str, Any]] = []
    cdx_deps: List[Dict[str, Any]] = [{"ref": root_ref, "dependsOn": sorted(set(root_info.get("direct_refs") or []))}]

    for c in components:
        lic_list = format_cdx_licenses(c.raw_license)
        supplier_obj = infer_component_supplier(c)
        has_sha512 = any(h["alg"] == "SHA-512" for h in c.hashes)
        comp_hash_tier = "SHA-512" if has_sha512 else ("SHA-256-ONLY" if c.hashes else "NONE")

        props = [
            {"name": "licensegate:risk-severity", "value": c.license_eval.severity},
            {"name": "licensegate:elected-license", "value": c.license_eval.chosen_license},
            {"name": "licensegate:dependency-depth", "value": "direct" if c.is_direct else "transitive"},
            {"name": "licensegate:allowlisted", "value": "true" if c.allowlisted else "false"},
            {"name": "eu-cra:bsi-tr-03183-2:hash-present", "value": "true" if bool(c.hashes) else "false"},
            {"name": "eu-cra:bsi-tr-03183-2:hash-tier", "value": comp_hash_tier},
        ]
        if c.allowlisted and c.allowlist_rule_id:
            props.append({"name": "licensegate:allowlist-rule", "value": c.allowlist_rule_id})
            if c.allowlist_expires_on:
                props.append({"name": "licensegate:allowlist-expires", "value": c.allowlist_expires_on})

        comp_obj: Dict[str, Any] = {
            "bom-ref": c.bom_ref,
            "type": "library",
            "name": c.name,
            "version": c.version or "0.0.0-missing",
            "supplier": supplier_obj,
            "scope": c.scope,
            "licenses": lic_list,
            "properties": props,
        }
        if c.purl:
            comp_obj["purl"] = c.purl
        if c.hashes:
            comp_obj["hashes"] = c.hashes
        if c.resolved_url:
            comp_obj["externalReferences"] = [{"type": "distribution", "url": c.resolved_url}]

        cdx_components.append(comp_obj)
        cdx_deps.append({"ref": c.bom_ref, "dependsOn": sorted(set(c.depends_on))})

    supplier_cov = round(
        100.0 * sum(1 for x in cdx_components if bool((x.get("supplier") or {}).get("name"))) / max(len(cdx_components), 1),
        1,
    ) if cdx_components else 100.0

    if deterministic_serial:
        seed = f"{root_ref}:{len(components)}:{','.join(sorted(c.bom_ref for c in components))}"
        serial_uuid = uuid.uuid5(uuid.NAMESPACE_URL, seed)
    else:
        serial_uuid = uuid.uuid4()

    meta_properties: List[Dict[str, str]] = [
        {"name": "eu-cra:regulation", "value": pol.regulation},
        {"name": "eu-cra:guideline", "value": pol.guideline},
        {"name": "eu-cra:art13:metadata-complete", "value": "true" if cra_audit["art13_metadata_complete"] else "false"},
        {"name": "eu-cra:art13:completeness-score", "value": f"{cra_audit['completeness_score']:.1f}"},
        {"name": "eu-cra:bsi-tr-03183-2:sha512-status", "value": bsi_hash["status"]},
        {"name": "eu-cra:bsi-tr-03183-2:sha512-coverage-pct", "value": f"{bsi_hash['sha512_coverage_pct']:.1f}"},
        {"name": "eu-cra:bsi-tr-03183-2:hash-coverage-pct", "value": f"{bsi_hash['hash_coverage_pct']:.1f}"},
        {"name": "eu-cra:bsi-tr-03183-2:supplier-coverage-pct", "value": f"{supplier_cov:.1f}"},
        {"name": "eu-cra:bsi-tr-03183-2:compliant-hashes", "value": "true" if bsi_hash["bsi_sha512_compliant"] else "false"},
        {"name": "eu-cra:bsi-tr-03183-2:remediation-note", "value": bsi_hash["remediation_note"]},
        {"name": "licensegate:zero-source-upload", "value": "true"},
        {"name": "licensegate:disclaimer", "value": LEGAL_DISCLAIMER_SHORT},
    ]

    if license_result and license_result.watermark:
        meta_properties.append({"name": "licensegate:customer-watermark", "value": license_result.watermark})
        if license_result.org:
            meta_properties.append({"name": "licensegate:licensed-org", "value": license_result.org})
        if license_result.license_id:
            meta_properties.append({"name": "licensegate:license-id", "value": license_result.license_id})
        meta_properties.append({"name": "licensegate:license-mode", "value": license_result.mode})

    sbom: Dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "lifecycles": [{"phase": "build"}],
            "authors": [
                {
                    "name": pol.author_name,
                    "email": pol.author_email,
                    "url": pol.author_url,
                }
            ],
            "supplier": {
                "name": (license_result.org if (license_result and license_result.valid and license_result.org) else pol.supplier_name),
                "url": [pol.author_url],
            },
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "LicenseGate-CRA",
                        "version": __version__,
                        "supplier": {
                            "name": "LicenseGate CRA (Zero-Source-Upload Engine)",
                            "url": [pol.author_url],
                        },
                    }
                ]
            },
            "component": {
                "bom-ref": root_ref,
                "type": "application",
                "name": root_info["name"],
                "version": root_info["version"],
                "purl": root_ref,
                "supplier": {
                    "name": (license_result.org if (license_result and license_result.valid and license_result.org) else pol.supplier_name),
                },
            },
            "properties": meta_properties,
        },
        "components": cdx_components,
        "dependencies": cdx_deps,
    }

    digest = compute_sbom_attestation_digest(sbom)
    sbom["metadata"]["properties"].append(
        {"name": "licensegate:sbom-sha256-attestation", "value": digest}
    )
    return sbom, digest


# ---------------------------------------------------------------------------
# 7. SARIF 2.1.0 Generator (GitHub Code Scanning & Enterprise SIEM Ready)
# ---------------------------------------------------------------------------

SARIF_RULES: List[Dict[str, Any]] = [
    {
        "id": "LG-CRIT-AGPL",
        "name": "NetworkCopyleftAGPL",
        "shortDescription": {"text": "AGPL network copyleft dependency detected"},
        "fullDescription": {"text": "AGPL licenses require source code disclosure over network interaction unless a commercial buyout license is executed."},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["license", "copyleft", "AGPL", "eu-cra"], "security-severity": "9.5"},
    },
    {
        "id": "LG-CRIT-SSPL",
        "name": "SourceAvailableSSPL",
        "shortDescription": {"text": "SSPL server-side public license dependency detected"},
        "fullDescription": {"text": "SSPL imposes broad service-stack disclosure obligations incompatible with proprietary SaaS delivery."},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["license", "SSPL", "eu-cra"], "security-severity": "9.0"},
    },
    {
        "id": "LG-CRIT-GPL",
        "name": "StrongCopyleftGPL",
        "shortDescription": {"text": "Strong copyleft (GPL/OSL/EUPL) dependency detected"},
        "fullDescription": {"text": "Strong copyleft without a safe linking exception contaminates proprietary derivative works."},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["license", "copyleft", "GPL", "eu-cra"], "security-severity": "8.8"},
    },
    {
        "id": "LG-HIGH-SOURCE-AVAIL",
        "name": "SourceAvailableRestriction",
        "shortDescription": {"text": "Source-available / commercial-use restricted license (BUSL/BSL/Elastic/FSL)"},
        "fullDescription": {"text": "Source-available licenses restrict competitive or production commercial use and require legal clearance."},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["license", "source-available", "eu-cra"], "security-severity": "7.5"},
    },
    {
        "id": "LG-HIGH-NOASSERTION",
        "name": "UnassertedOrMalformedLicense",
        "shortDescription": {"text": "Missing, unasserted (NOASSERTION), or malformed SPDX license"},
        "fullDescription": {"text": "EU CRA Art. 13 and M&A IP due diligence require verifiable SPDX license provenance for every component."},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["license", "provenance", "eu-cra"], "security-severity": "7.0"},
    },
    {
        "id": "LG-HIGH-RUGPULL",
        "name": "VersionBumpLicenseRugPull",
        "shortDescription": {"text": "Version-bump license regression (rug-pull) detected"},
        "fullDescription": {"text": "A previously permissive dependency escalated to a copyleft or source-available license upon upgrade."},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["license", "rug-pull", "supply-chain"], "security-severity": "8.5"},
    },
    {
        "id": "LG-MED-WEAK-COPYLEFT",
        "name": "WeakCopyleftNotice",
        "shortDescription": {"text": "Weak copyleft license (LGPL/MPL/EPL) detected"},
        "fullDescription": {"text": "Verify dynamic linking isolation and preserve attribution/source-offer notices."},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["license", "weak-copyleft"], "security-severity": "4.5"},
    },
    {
        "id": "LG-LOW-EXCEPTION",
        "name": "CopyleftWithSafeException",
        "shortDescription": {"text": "Copyleft license with recognized linking/runtime exception"},
        "fullDescription": {"text": "Verify usage remains within the scope of the SPDX exception clause."},
        "defaultConfiguration": {"level": "note"},
        "properties": {"tags": ["license", "spdx-exception"], "security-severity": "2.0"},
    },
    {
        "id": "LG-CRA-COMPLETENESS",
        "name": "EuCraArt13MetadataGap",
        "shortDescription": {"text": "EU CRA (Regulation (EU) 2024/2847 Art. 13) SBOM completeness gap"},
        "fullDescription": {"text": "Component lacks mandatory EU CRA / BSI TR-03183-2 metadata (supplier, purl, pinned version, or SPDX license)."},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["eu-cra", "sbom", "bsi-tr-03183-2"], "security-severity": "5.0"},
    },
]


def _pick_sarif_rule_and_level(pkg: Dict[str, Any]) -> Tuple[str, str]:
    sev = pkg["severity"]
    flags = set(pkg.get("flags") or [])
    if pkg.get("is_rug_pull"):
        return "LG-HIGH-RUGPULL", "error"
    if sev == "BLOCK_CRITICAL":
        if "NETWORK_COPYLEFT_AGPL" in flags:
            return "LG-CRIT-AGPL", "error"
        if "SOURCE_AVAILABLE_SSPL" in flags:
            return "LG-CRIT-SSPL", "error"
        return "LG-CRIT-GPL", "error"
    if sev == "REVIEW_HIGH":
        level = "error" if pkg.get("scope") == "required" else "warning"
        if "UNKNOWN_LICENSE" in flags or "SPDX_PARSE_ERROR" in flags:
            return "LG-HIGH-NOASSERTION", level
        return "LG-HIGH-SOURCE-AVAIL", level
    if sev == "REVIEW_MEDIUM":
        return "LG-MED-WEAK-COPYLEFT", "warning"
    return "LG-LOW-EXCEPTION", "note"


def build_sarif_2_1_0(
    gate_result: Dict[str, Any],
    artifact_uri: str = "package-lock.json",
    cra_completeness: Optional[Dict[str, Any]] = None,
    license_result: Optional[LicenseVerifyResult] = None,
) -> Dict[str, Any]:
    """Build a standards-compliant SARIF 2.1.0 report with optional Customer Watermark."""
    results: List[Dict[str, Any]] = []
    watermark = license_result.watermark if (license_result and license_result.watermark) else None

    for pkg in gate_result.get("flagged_new_packages") or []:
        rule_id, level = _pick_sarif_rule_and_level(pkg)
        fingerprint_src = f"{rule_id}:{pkg['name']}@{pkg['version']}:{pkg['raw_license']}"
        fp = hashlib.sha256(fingerprint_src.encode("utf-8")).hexdigest()[:32]
        res_props: Dict[str, Any] = {
            "package": pkg["name"],
            "version": pkg["version"],
            "ecosystem": pkg["ecosystem"],
            "purl": pkg["purl"],
            "license": pkg["raw_license"],
            "severity": pkg["severity"],
            "provenanceChain": pkg["depth_path"],
            "isRugPull": bool(pkg.get("is_rug_pull")),
        }
        if watermark:
            res_props["customerWatermark"] = watermark

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": (
                        f"{pkg['name']}@{pkg['version']} ({pkg['raw_license']}) — {pkg['severity']}: "
                        f"{pkg['reason']} | Provenance: {pkg['depth_path']}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "partialFingerprints": {"licensegateId": fp},
                "properties": res_props,
            }
        )

    if cra_completeness:
        for issue in cra_completeness.get("issues") or []:
            if issue.get("field") == "license":
                # Already reported via LG-HIGH-NOASSERTION for license findings
                continue
            fp = hashlib.sha256(f"{issue['code']}:{issue['package']}".encode("utf-8")).hexdigest()[:32]
            results.append(
                {
                    "ruleId": "LG-CRA-COMPLETENESS",
                    "level": "warning",
                    "message": {"text": f"[{issue['code']}] {issue['message']}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": artifact_uri},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                    "partialFingerprints": {"licensegateId": fp},
                    "properties": {
                        "craIssueCode": issue["code"],
                        "missingField": issue["field"],
                        "package": issue["package"],
                    },
                }
            )

    run_props: Dict[str, Any] = {
        "zeroSourceUpload": True,
        "disclaimer": LEGAL_DISCLAIMER_SHORT,
        "gateStatus": gate_result["status"],
        "exitCode": gate_result["exit_code"],
        "sbomAttestationSha256": gate_result.get("sbom_attestation_sha256") or "",
    }
    driver_props: Dict[str, Any] = {"zeroSourceUpload": True}
    if watermark:
        run_props["customerWatermark"] = watermark
        driver_props["customerWatermark"] = watermark
        if license_result and license_result.org:
            run_props["licensedOrg"] = license_result.org
        if license_result and license_result.license_id:
            run_props["licenseId"] = license_result.license_id

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LicenseGate CRA",
                        "version": __version__,
                        "informationUri": "https://licensegate.dev",
                        "rules": SARIF_RULES,
                        "properties": driver_props,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": gate_result["generated_at_utc"],
                        "properties": run_props,
                    }
                ],
                "results": results,
                "properties": run_props,
            }
        ],
    }


# ---------------------------------------------------------------------------
# 8. PR Diff Policy Gate, Markdown & Zero-Egress HTML Report Generators
# ---------------------------------------------------------------------------

def evaluate_pr_gate(
    base_comps: Optional[List[Component]],
    head_comps: List[Component],
    pr_title: str,
    policy: Optional[PolicyConfig] = None,
    sbom_attestation_sha256: str = "",
    elapsed_ms: float = 0.0,
    license_result: Optional[LicenseVerifyResult] = None,
    expired_allowlist_events: Optional[List[Dict[str, Any]]] = None,
    cra_completeness: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    pol = policy or PolicyConfig()
    is_diff_mode = base_comps is not None
    base_list = base_comps if base_comps is not None else []

    filtered_head = [c for c in head_comps if pol.include_dev_dependencies or c.scope == "required"]
    filtered_base = [c for c in base_list if pol.include_dev_dependencies or c.scope == "required"]

    cra_audit = cra_completeness if cra_completeness is not None else audit_cra_completeness(filtered_head)

    base_keys = {c.purl or c.bom_ref for c in filtered_base}
    head_keys = {c.purl or c.bom_ref for c in filtered_head}

    base_by_name: Dict[str, Component] = {}
    for bc in filtered_base:
        prev = base_by_name.get(bc.name)
        if prev is None or SEVERITY_RANK[bc.license_eval.severity] < SEVERITY_RANK[prev.license_eval.severity]:
            base_by_name[bc.name] = bc

    if is_diff_mode:
        new_comps = [c for c in filtered_head if (c.purl or c.bom_ref) not in base_keys]
        removed_comps = [c for c in filtered_base if (c.purl or c.bom_ref) not in head_keys]
    else:
        new_comps = list(filtered_head)
        removed_comps = []

    rug_pulls: List[Dict[str, Any]] = []
    rug_pull_refs: Set[str] = set()
    if is_diff_mode:
        for hc in new_comps:
            prev = base_by_name.get(hc.name)
            if prev is not None:
                if SEVERITY_RANK[hc.license_eval.severity] > SEVERITY_RANK[prev.license_eval.severity]:
                    rug_pull_refs.add(hc.bom_ref)
                    rug_pulls.append(
                        {
                            "name": hc.name,
                            "base_version": prev.version,
                            "head_version": hc.version,
                            "base_license": prev.raw_license,
                            "head_license": hc.raw_license,
                            "base_severity": prev.license_eval.severity,
                            "head_severity": hc.license_eval.severity,
                            "purl": hc.purl,
                            "depth_path": hc.depth_path,
                        }
                    )

    def bucket(comps: List[Component]) -> Dict[str, List[Component]]:
        b: Dict[str, List[Component]] = {
            "BLOCK_CRITICAL": [],
            "REVIEW_HIGH": [],
            "REVIEW_MEDIUM": [],
            "REVIEW_LOW": [],
            "PASS": [],
        }
        for c in comps:
            b[c.license_eval.severity].append(c)
        return b

    head_b = bucket(filtered_head)
    new_b = bucket(new_comps)
    allowlisted_comps = [c for c in filtered_head if c.allowlisted]

    eval_target_b = head_b if pol.fail_on_baseline_debt else new_b
    blocking_violations: List[Component] = []
    for sev in pol.fail_on_severities:
        blocking_violations.extend(eval_target_b.get(sev, []))
    for sev in pol.fail_on_prod_severities:
        blocking_violations.extend([c for c in eval_target_b.get(sev, []) if c.scope == "required"])

    seen_blk: Set[str] = set()
    unique_blockers: List[Component] = []
    for c in blocking_violations:
        if c.bom_ref not in seen_blk:
            seen_blk.add(c.bom_ref)
            unique_blockers.append(c)

    cra_block = bool(pol.fail_on_cra_incomplete and not cra_audit["art13_metadata_complete"])
    should_block = (
        len(unique_blockers) > 0
        or (pol.fail_on_license_regression and len(rug_pulls) > 0)
        or cra_block
    )

    bsi_hash = classify_bsi_sha512_compliance(filtered_head, min_hash_coverage_pct=pol.min_hash_coverage_pct)
    total = max(len(filtered_head), 1)
    with_hashes = bsi_hash["with_hashes"]
    with_sha512 = bsi_hash["with_sha512"]
    with_sha256 = bsi_hash["with_sha256"]
    with_purl = sum(1 for c in filtered_head if c.purl.startswith("pkg:"))
    hash_cov = bsi_hash["hash_coverage_pct"]
    sha512_cov = bsi_hash["sha512_coverage_pct"]
    sha256_cov = bsi_hash["sha256_coverage_pct"]
    purl_cov = round(100.0 * with_purl / total, 1) if filtered_head else 100.0
    supplier_cov = round(
        100.0 * (total - cra_audit["missing_supplier_count"]) / total, 1
    ) if filtered_head else 100.0
    bsi_sha512_status = bsi_hash["status"]
    bsi_remediation_note = bsi_hash["remediation_note"]

    score = 100
    score -= min(50, len(head_b["BLOCK_CRITICAL"]) * 25)
    score -= min(30, len(head_b["REVIEW_HIGH"]) * 8)
    score -= min(10, len(head_b["REVIEW_MEDIUM"]) * 2)
    if bsi_sha512_status == "MISSING_HASHES":
        score -= 10
    elif bsi_sha512_status == "PARTIAL_HASH_SHA256_ONLY":
        score -= 5
    if not cra_audit["art13_metadata_complete"]:
        score -= 5
    score = max(0, score)

    status_label = "BLOCKED (EXIT 1)" if should_block else "PASSED (EXIT 0)"
    new_prod_high = [c for c in new_b["REVIEW_HIGH"] if c.scope == "required"]
    baseline_debt_count = (
        (len(head_b["BLOCK_CRITICAL"]) - len(new_b["BLOCK_CRITICAL"]))
        + (len(head_b["REVIEW_HIGH"]) - len(new_b["REVIEW_HIGH"]))
    ) if is_diff_mode else 0

    flagged_new = new_b["BLOCK_CRITICAL"] + new_b["REVIEW_HIGH"] + new_b["REVIEW_MEDIUM"] + new_b["REVIEW_LOW"]
    dual_saved = [
        c for c in new_comps
        if "DUAL_LICENSE_ELECTED" in c.license_eval.flags and c.license_eval.severity == "PASS"
    ]

    watermark = license_result.watermark if (license_result and license_result.watermark) else None

    md_lines = [
        f"## LicenseGate CRA — PR Supply-Chain & EU CRA Gate: **{status_label}**",
        "",
        f"> **{LEGAL_DISCLAIMER_SHORT}**",
        "",
    ]
    if watermark:
        md_lines.append(f"> **Appliance License Watermark**: `{watermark}`")
        md_lines.append("")

    md_lines.extend(
        [
            f"- **PR / Scan Target**: `{pr_title}`",
            f"- **Execution Mode**: `Zero-Source-Upload (100% Local Execution — 0 bytes source egress)`",
            f"- **Components Scanned**: `{len(filtered_head)}` (`+{len(new_comps)}` new, `-{len(removed_comps)}` removed) | **Org Allowlisted**: `{len(allowlisted_comps)}`",
            f"- **EU CRA Art. 13 Completeness**: `{cra_audit['completeness_score']}%` (missing supplier: `{cra_audit['missing_supplier_count']}`, missing purl: `{cra_audit['missing_purl_count']}`, missing version: `{cra_audit['missing_version_count']}`)",
            f"- **BSI TR-03183-2 v2.1 Integrity**: `{bsi_sha512_status}` | **Hash Coverage**: `{hash_cov}%` (`SHA-512: {with_sha512}`, `SHA-256: {with_sha256}`) | **PURL Coverage**: `{purl_cov}%`",
            f"- **EU CRA / M&A Readiness Score**: **`{score}/100`**",
            f"- **BSI TR-03183-2 v2.1 Note**: {bsi_remediation_note}",
        ]
    )
    if sbom_attestation_sha256:
        md_lines.append(f"- **CycloneDX 1.6 SHA-256 Attestation**: `{sbom_attestation_sha256}`")

    md_lines.extend(
        [
            "",
            "### Risk Summary (Head vs Newly Introduced in PR)",
            "| Severity Tier | Policy Action | Total in Head | **New in PR** |",
            "| :--- | :--- | :---: | :---: |",
            f"| **CRITICAL (`AGPL` / `SSPL` / `GPL`)** | HARD BLOCK MERGE | {len(head_b['BLOCK_CRITICAL'])} | **{len(new_b['BLOCK_CRITICAL'])}** |",
            f"| **HIGH (`BUSL` / `Elastic` / `NOASSERTION`)** | BLOCK PROD / M&A REVIEW | {len(head_b['REVIEW_HIGH'])} | **{len(new_b['REVIEW_HIGH'])}** ({len(new_prod_high)} prod) |",
            f"| **MEDIUM (`LGPL` / `MPL` / `EPL`)** | WARN / ATTRIBUTION CHECK | {len(head_b['REVIEW_MEDIUM'])} | {len(new_b['REVIEW_MEDIUM'])} |",
            f"| **LOW (Permissive / Exceptions)** | PASS WITH NOTICE | {len(head_b['REVIEW_LOW'])} | {len(new_b['REVIEW_LOW'])} |",
            f"| **CLEAN (Permissive / Elected OR / Allowlisted)** | PASS | {len(head_b['PASS'])} | {len(new_b['PASS'])} |",
            "",
        ]
    )

    if rug_pulls:
        md_lines.extend(
            [
                "### Version-Bump License Rug-Pulls Detected!",
                "| Package | Version Bump | License Change | Severity Escalation |",
                "| :--- | :---: | :--- | :---: |",
            ]
        )
        for rp in rug_pulls:
            md_lines.append(
                f"| `{rp['name']}` | `{rp['base_version']} -> {rp['head_version']}` | `{rp['base_license']}` -> **`{rp['head_license']}`** | `{rp['base_severity']}` -> **{rp['head_severity']}** |"
            )
        md_lines.append("")

    if flagged_new:
        md_lines.extend(
            [
                "### Newly Introduced License Contamination & Provenance Findings",
                "| Package | Scope | License Expression | Severity | Provenance Chain | Remediation / Risk Note |",
                "| :--- | :---: | :--- | :---: | :--- | :--- |",
            ]
        )
        for c in flagged_new:
            rp_tag = " **[RUG-PULL]**" if c.bom_ref in rug_pull_refs else ""
            md_lines.append(
                f"| `{c.name}@{c.version or 'unpinned'}`{rp_tag} | `{c.scope}` | `{c.raw_license}` | **{c.license_eval.severity}** | `{c.depth_path}` | {c.license_eval.reason} |"
            )
        md_lines.append("")

    if dual_saved:
        md_lines.append("### Zero-False-Positive SPDX Dual-License Elections (`OR` Evaluated via AST)")
        for c in dual_saved:
            md_lines.append(f"- `{c.name}@{c.version}` (`{c.raw_license}`) -> **PASS**: {c.license_eval.reason}")
        md_lines.append("")

    if allowlisted_comps:
        md_lines.append(f"### Audited Org Allowlist Applied (`{len(allowlisted_comps)}` packages)")
        for c in allowlisted_comps[:15]:
            md_lines.append(
                f"- `{c.name}@{c.version}` (`{c.raw_license_original}`) — Rule `{c.allowlist_rule_id}` "
                f"(expires `{c.allowlist_expires_on or 'never'}`)"
            )
        if len(allowlisted_comps) > 15:
            md_lines.append(f"- _...and {len(allowlisted_comps) - 15} more allowlisted packages._")
        md_lines.append("")

    if watermark:
        md_lines.append(f"---\n_{watermark} | LicenseGate CRA v{__version__}_")

    return {
        "schema_version": "2.0",
        "tool_version": __version__,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "disclaimer": LEGAL_DISCLAIMER_FULL,
        "pr_title": pr_title,
        "is_diff_mode": is_diff_mode,
        "passed": not should_block,
        "exit_code": 1 if should_block else 0,
        "status": status_label,
        "elapsed_ms": round(elapsed_ms, 2),
        "total_components": len(filtered_head),
        "new_components": len(new_comps),
        "removed_components": len(removed_comps),
        "allowlisted_count": len(allowlisted_comps),
        "baseline_debt_count": max(0, baseline_debt_count),
        "hash_coverage_pct": hash_cov,
        "sha512_coverage_pct": sha512_cov,
        "sha256_coverage_pct": sha256_cov,
        "purl_coverage_pct": purl_cov,
        "supplier_coverage_pct": supplier_cov,
        "bsi_sha512_status": bsi_sha512_status,
        "bsi_remediation_note": bsi_remediation_note,
        "hash_breakdown": {"sha512": with_sha512, "sha256": with_sha256, "total_with_hash": with_hashes},
        "bsi_tr_03183_2_compliant": bsi_hash["bsi_sha512_compliant"] and purl_cov == 100.0 and supplier_cov == 100.0,
        "cra_completeness": cra_audit,
        "readiness_score": score,
        "sbom_attestation_sha256": sbom_attestation_sha256,
        "customer_watermark": watermark,
        "counts_head": {k: len(v) for k, v in head_b.items()},
        "counts_new": {k: len(v) for k, v in new_b.items()},
        "blocking_violations_count": len(unique_blockers),
        "license_rug_pulls": rug_pulls,
        "expired_allowlist_events": expired_allowlist_events or [],
        "license_entitlement": license_result.to_dict() if license_result else None,
        "flagged_new_packages": [
            {
                "name": c.name,
                "version": c.version,
                "ecosystem": c.ecosystem,
                "purl": c.purl,
                "scope": c.scope,
                "raw_license": c.raw_license,
                "raw_license_original": c.raw_license_original,
                "chosen_license": c.license_eval.chosen_license,
                "severity": c.license_eval.severity,
                "depth_path": c.depth_path,
                "reason": c.license_eval.reason,
                "flags": c.license_eval.flags,
                "is_rug_pull": c.bom_ref in rug_pull_refs,
            }
            for c in flagged_new
        ],
        "dual_license_elections": [
            {
                "name": c.name,
                "version": c.version,
                "raw_license": c.raw_license,
                "chosen_license": c.license_eval.chosen_license,
                "reason": c.license_eval.reason,
            }
            for c in dual_saved
        ],
        "allowlisted_packages": [
            {
                "name": c.name,
                "version": c.version,
                "raw_license_original": c.raw_license_original,
                "rule_id": c.allowlist_rule_id,
                "justification": c.allowlist_justification,
                "approved_by": c.allowlist_approved_by,
                "expires_on": c.allowlist_expires_on,
            }
            for c in allowlisted_comps
        ],
        "markdown_report": "\n".join(md_lines),
    }


def _safe_json_for_script_tag(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False).replace("</", "<\\/")


_FAVICON_DATA_URI = (
    "data:image/svg+xml,"
    "%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E"
    "%3Cpath fill='%234ea1ff' d='M16 2L4 7v8c0 7.5 5.1 13.7 12 15 6.9-1.3 12-7.5 12-15V7L16 2z'/%3E"
    "%3Cpath fill='%230b1020' d='M14.3 20.6l-4.2-4.2 1.8-1.8 2.4 2.4 5.8-5.8 1.8 1.8-7.6 7.6z'/%3E"
    "%3C/svg%3E"
)


def render_html_audit_report(gate_result: Dict[str, Any], sbom_summary: Optional[Dict[str, Any]] = None) -> str:
    """
    Generate a zero-CDN, self-contained executive interactive HTML audit report.
    Embeds Customer Watermark when running under #13 Air-Gapped Perpetual Appliance license.
    """
    esc = html_lib.escape
    is_blocked = gate_result["exit_code"] != 0
    verdict_cls = "verdict-block" if is_blocked else "verdict-pass"
    verdict_icon = "&#9940;" if is_blocked else "&#9989;"
    score = gate_result["readiness_score"]
    hash_cov = gate_result["hash_coverage_pct"]
    purl_cov = gate_result["purl_coverage_pct"]
    counts_head = gate_result["counts_head"]
    counts_new = gate_result["counts_new"]
    attestation = gate_result.get("sbom_attestation_sha256") or "N/A"
    entitlement = gate_result.get("license_entitlement") or {}
    tier_label = entitlement.get("tier") or "community / local"
    watermark = gate_result.get("customer_watermark") or entitlement.get("watermark")
    cra = gate_result.get("cra_completeness") or {}

    watermark_banner = (
        f'<div class="watermark-bar" role="status">'
        f'<span class="wm-tag">AIR-GAP LICENSE WATERMARK</span> '
        f'<code>{esc(str(watermark))}</code></div>'
        if watermark
        else ""
    )

    finding_rows = []
    for pkg in gate_result.get("flagged_new_packages") or []:
        sev = pkg["severity"]
        rp_badge = '<span class="pill pill-rugpull">RUG-PULL</span>' if pkg.get("is_rug_pull") else ""
        finding_rows.append(
            f'<tr data-severity="{esc(sev)}" data-search="{esc((pkg["name"] + " " + pkg["raw_license"] + " " + pkg["depth_path"]).lower())}">'
            f'<td><code>{esc(pkg["name"])}@{esc(pkg["version"] or "unpinned")}</code> {rp_badge}<div class="sub-muted">{esc(pkg["ecosystem"])}</div></td>'
            f'<td><span class="pill pill-scope">{esc(pkg["scope"])}</span></td>'
            f'<td><code>{esc(pkg["raw_license"])}</code></td>'
            f'<td><span class="pill pill-{esc(sev.lower())}">{esc(sev)}</span></td>'
            f'<td class="chain-cell"><code>{esc(pkg["depth_path"])}</code></td>'
            f'<td>{esc(pkg["reason"])}</td>'
            f"</tr>"
        )
    if not finding_rows:
        finding_rows.append(
            '<tr><td colspan="6" class="empty-row">No newly introduced copyleft, source-available, or unasserted license findings.</td></tr>'
        )

    dual_items = []
    for dl in gate_result.get("dual_license_elections") or []:
        dual_items.append(
            f'<li><code>{esc(dl["name"])}@{esc(dl["version"])}</code> '
            f'<code>{esc(dl["raw_license"])}</code> &rarr; <strong class="ok-text">ELECTED {esc(dl["chosen_license"])} (PASS)</strong> '
            f'<span class="sub-muted">— {esc(dl["reason"])}</span></li>'
        )
    dual_html = (
        f'<section class="card"><h2>Zero-False-Positive SPDX Dual-License Elections (<code>OR</code> AST)</h2><ul class="clean-list">{"".join(dual_items)}</ul></section>'
        if dual_items
        else ""
    )

    allow_rows = []
    for al in gate_result.get("allowlisted_packages") or []:
        allow_rows.append(
            f"<tr>"
            f'<td><code>{esc(al["name"])}@{esc(al["version"])}</code></td>'
            f'<td><code>{esc(al["raw_license_original"])}</code></td>'
            f'<td><span class="pill pill-pass">{esc(al["rule_id"] or "")}</span></td>'
            f'<td>{esc(al["justification"] or "")}</td>'
            f'<td>{esc(al["approved_by"] or "policy")}</td>'
            f'<td><code>{esc(al["expires_on"] or "never")}</code></td>'
            f"</tr>"
        )
    allow_html = (
        '<section class="card">'
        f'<h2>Audited Org Allowlist Trail ({len(allow_rows)} Approved Packages)</h2>'
        '<div class="table-wrap"><table><thead><tr>'
        '<th>Package</th><th>Original License Field</th><th>Rule ID</th><th>Legal Justification</th><th>Approved By</th><th>Expires</th>'
        f'</tr></thead><tbody>{"".join(allow_rows)}</tbody></table></div></section>'
        if allow_rows
        else ""
    )

    rp_rows = []
    for rp in gate_result.get("license_rug_pulls") or []:
        rp_rows.append(
            f"<tr>"
            f'<td><code>{esc(rp["name"])}</code></td>'
            f'<td><code>{esc(rp["base_version"])} &rarr; {esc(rp["head_version"])}</code></td>'
            f'<td><code>{esc(rp["base_license"])}</code> &rarr; <strong><code>{esc(rp["head_license"])}</code></strong></td>'
            f'<td><span class="pill pill-{esc(rp["head_severity"].lower())}">{esc(rp["base_severity"])} &rarr; {esc(rp["head_severity"])}</span></td>'
            f"</tr>"
        )
    rp_html = (
        '<section class="card card-alert">'
        '<h2>Version-Bump License Rug-Pulls Detected</h2>'
        '<div class="table-wrap"><table><thead><tr>'
        '<th>Package</th><th>Version Bump</th><th>License Regression</th><th>Severity Shift</th>'
        f'</tr></thead><tbody>{"".join(rp_rows)}</tbody></table></div></section>'
        if rp_rows
        else ""
    )

    export_payload = {
        "gate_summary": {k: v for k, v in gate_result.items() if k != "markdown_report"},
        "cyclonedx_1_6_metadata": sbom_summary or {},
    }
    embedded_json = _safe_json_for_script_tag(export_payload)

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<link rel="icon" type="image/svg+xml" href="{_FAVICON_DATA_URI}" />
<title>LicenseGate CRA Audit Report — {esc(gate_result["pr_title"])}</title>
<style>
  :root {{
    --bg: #0b1020; --surface: #121a30; --surface-2: #192442; --border: #27355c;
    --text: #e6edf7; --muted: #93a4c7; --accent: #4ea1ff;
    --pass: #16c784; --pass-bg: rgba(22, 199, 132, 0.14);
    --block: #ff4d6d; --block-bg: rgba(255, 77, 109, 0.14);
    --high: #ff9f43; --high-bg: rgba(255, 159, 67, 0.16);
    --med: #f7d154; --med-bg: rgba(247, 209, 84, 0.15);
    --low: #5bc0ff; --low-bg: rgba(91, 192, 255, 0.15);
    --code-bg: #0d1426; --shadow: 0 12px 32px rgba(0, 0, 0, 0.35);
  }}
  [data-theme="light"] {{
    --bg: #f4f7fb; --surface: #ffffff; --surface-2: #eef3fa; --border: #d5dfee;
    --text: #14213d; --muted: #526382; --accent: #1d6fe8;
    --pass: #0e9f6e; --pass-bg: rgba(14, 159, 110, 0.12);
    --block: #dc2626; --block-bg: rgba(220, 38, 38, 0.11);
    --high: #d97706; --high-bg: rgba(217, 119, 6, 0.12);
    --med: #a16207; --med-bg: rgba(202, 138, 4, 0.12);
    --low: #0284c7; --low-bg: rgba(2, 132, 199, 0.12);
    --code-bg: #eef2f9; --shadow: 0 8px 24px rgba(20, 33, 61, 0.08);
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Helvetica, Arial, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  .wrap {{ max-width: 1220px; margin: 0 auto; padding: 24px 20px 56px; }}
  .disclaimer-bar {{ background: var(--high-bg); border: 1px solid var(--high); color: var(--text); border-radius: 10px; padding: 12px 16px; font-size: 13px; margin-bottom: 14px; display: flex; gap: 10px; align-items: flex-start; }}
  .disclaimer-tag {{ background: var(--high); color: #111; font-weight: 800; padding: 2px 8px; border-radius: 5px; white-space: nowrap; font-size: 11px; }}
  .watermark-bar {{ background: rgba(78, 161, 255, 0.14); border: 1px solid var(--accent); border-radius: 10px; padding: 10px 14px; font-size: 13px; margin-bottom: 16px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
  .wm-tag {{ background: var(--accent); color: #081226; font-weight: 800; padding: 2px 8px; border-radius: 5px; font-size: 11px; }}
  .topbar {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 18px; }}
  .brand {{ font-size: 20px; font-weight: 800; letter-spacing: -0.3px; }}
  .brand span {{ color: var(--accent); }}
  .actions {{ display: flex; gap: 10px; flex-wrap: wrap; }}
  button {{ cursor: pointer; border: 1px solid var(--border); background: var(--surface); color: var(--text); padding: 8px 14px; border-radius: 8px; font-weight: 600; font-size: 13px; }}
  button:hover {{ border-color: var(--accent); }}
  .btn-primary {{ background: var(--accent); border-color: var(--accent); color: #fff; }}
  .verdict {{ border-radius: 14px; padding: 22px 24px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; gap: 20px; flex-wrap: wrap; box-shadow: var(--shadow); }}
  .verdict-pass {{ background: var(--pass-bg); border: 1.5px solid var(--pass); }}
  .verdict-block {{ background: var(--block-bg); border: 1.5px solid var(--block); }}
  .verdict h1 {{ margin: 0 0 6px; font-size: 24px; }}
  .meta-line {{ font-size: 13px; color: var(--muted); display: flex; flex-wrap: wrap; gap: 14px; }}
  .score-box {{ text-align: center; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 12px 20px; min-width: 150px; }}
  .score-num {{ font-size: 32px; font-weight: 800; line-height: 1.1; }}
  .score-lbl {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--muted); }}
  .grid-4 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 20px; }}
  .kpi {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px; box-shadow: var(--shadow); }}
  .kpi-title {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; color: var(--muted); }}
  .kpi-val {{ font-size: 28px; font-weight: 800; margin: 4px 0; }}
  .kpi-sub {{ font-size: 12px; color: var(--muted); }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 20px; margin-bottom: 20px; box-shadow: var(--shadow); }}
  .card-alert {{ border-color: var(--block); }}
  .card h2 {{ margin: 0 0 14px; font-size: 17px; }}
  .meter-track {{ width: 100%; height: 14px; background: var(--surface-2); border-radius: 999px; overflow: hidden; border: 1px solid var(--border); margin: 8px 0 10px; }}
  .meter-fill {{ height: 100%; background: linear-gradient(90deg, var(--accent), var(--pass)); width: {min(100.0, max(0.0, hash_cov))}%; }}
  .controls {{ display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 12px; }}
  .search-input {{ background: var(--code-bg); border: 1px solid var(--border); color: var(--text); padding: 8px 12px; border-radius: 8px; min-width: 260px; font-size: 13px; }}
  .filter-bar {{ display: flex; gap: 6px; flex-wrap: wrap; }}
  .filter-btn.active {{ background: var(--accent); border-color: var(--accent); color: #fff; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; }}
  code {{ background: var(--code-bg); padding: 2px 6px; border-radius: 5px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }}
  .chain-cell code {{ word-break: break-word; display: inline-block; }}
  .sub-muted {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .empty-row {{ text-align: center; color: var(--muted); padding: 24px; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.3px; }}
  .pill-block_critical {{ background: var(--block-bg); color: var(--block); border: 1px solid var(--block); }}
  .pill-review_high {{ background: var(--high-bg); color: var(--high); border: 1px solid var(--high); }}
  .pill-review_medium {{ background: var(--med-bg); color: var(--med); border: 1px solid var(--med); }}
  .pill-review_low {{ background: var(--low-bg); color: var(--low); border: 1px solid var(--low); }}
  .pill-pass {{ background: var(--pass-bg); color: var(--pass); border: 1px solid var(--pass); }}
  .pill-scope {{ background: var(--surface-2); color: var(--muted); border: 1px solid var(--border); }}
  .pill-rugpull {{ background: var(--block); color: #fff; margin-left: 4px; }}
  .ok-text {{ color: var(--pass); }}
  .clean-list {{ margin: 0; padding-left: 20px; }}
  .clean-list li {{ margin-bottom: 6px; font-size: 13px; }}
  .attest-box {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; background: var(--code-bg); border: 1px solid var(--border); border-radius: 10px; padding: 10px 14px; margin-top: 12px; font-size: 12px; }}
  footer {{ margin-top: 28px; font-size: 12px; color: var(--muted); border-top: 1px solid var(--border); padding-top: 14px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="disclaimer-bar" role="note">
    <span class="disclaimer-tag">LEGAL NOTICE</span>
    <div><strong>{esc(LEGAL_DISCLAIMER_SHORT)}</strong> — {esc(LEGAL_DISCLAIMER_FULL)}</div>
  </div>
  {watermark_banner}

  <div class="topbar">
    <div class="brand">LicenseGate <span>CRA</span> <span class="pill pill-pass">ZERO-SOURCE-UPLOAD</span></div>
    <div class="actions">
      <button type="button" id="themeToggle" onclick="toggleTheme()">Toggle Light / Dark</button>
      <button type="button" class="btn-primary" onclick="downloadJsonSummary()">Download JSON Audit Summary</button>
    </div>
  </div>

  <section class="verdict {verdict_cls}">
    <div>
      <h1>{verdict_icon} Compliance Gate: {esc(gate_result["status"])}</h1>
      <div class="meta-line">
        <span><strong>Target:</strong> {esc(gate_result["pr_title"])}</span>
        <span><strong>Generated UTC:</strong> {esc(gate_result["generated_at_utc"])}</span>
        <span><strong>Latency:</strong> {gate_result["elapsed_ms"]} ms</span>
        <span><strong>Entitlement Tier:</strong> {esc(str(tier_label))}</span>
        <span><strong>Source Egress:</strong> 0 bytes</span>
      </div>
    </div>
    <div class="score-box">
      <div class="score-num">{score}/100</div>
      <div class="score-lbl">EU CRA / M&amp;A Score</div>
    </div>
  </section>

  <section class="grid-4">
    <div class="kpi">
      <div class="kpi-title">Critical Blockers (AGPL/SSPL/GPL)</div>
      <div class="kpi-val" style="color: var(--block);">{counts_new["BLOCK_CRITICAL"]}</div>
      <div class="kpi-sub">New in Scan (Total in Head: {counts_head["BLOCK_CRITICAL"]})</div>
    </div>
    <div class="kpi">
      <div class="kpi-title">High Risk (BUSL/Elastic/NOASSERTION)</div>
      <div class="kpi-val" style="color: var(--high);">{counts_new["REVIEW_HIGH"]}</div>
      <div class="kpi-sub">New in Scan (Total in Head: {counts_head["REVIEW_HIGH"]})</div>
    </div>
    <div class="kpi">
      <div class="kpi-title">Components Scanned</div>
      <div class="kpi-val">{gate_result["total_components"]}</div>
      <div class="kpi-sub">+{gate_result["new_components"]} added / -{gate_result["removed_components"]} removed | {gate_result["allowlisted_count"]} allowlisted</div>
    </div>
    <div class="kpi">
      <div class="kpi-title">EU CRA Art. 13 Completeness</div>
      <div class="kpi-val" style="color: var(--accent);">{cra.get("completeness_score", 100.0)}%</div>
      <div class="kpi-sub">Missing supplier: {cra.get("missing_supplier_count", 0)} | purl: {cra.get("missing_purl_count", 0)} | ver: {cra.get("missing_version_count", 0)}</div>
    </div>
  </section>

  <section class="card">
    <h2>EU CRA Regulation (EU) 2024/2847 Art. 13 &amp; BSI TR-03183-2 v2.1 CycloneDX 1.6 Integrity</h2>
    <div class="meta-line">
      <span><strong>BSI SHA-512 Status:</strong> <span class="pill {"pill-pass" if gate_result.get("bsi_sha512_status") == "FULL_BSI_SHA512" else "pill-review_high"}">{esc(str(gate_result.get("bsi_sha512_status", "UNKNOWN")))}</span></span>
      <span><strong>Hash Coverage:</strong> {hash_cov}% (SHA-512: {gate_result["hash_breakdown"]["sha512"]}, SHA-256: {gate_result["hash_breakdown"]["sha256"]})</span>
      <span><strong>PURL Coverage:</strong> {purl_cov}%</span>
      <span><strong>Supplier Coverage:</strong> {gate_result.get("supplier_coverage_pct", 100.0)}%</span>
    </div>
    <div class="meter-track"><div class="meter-fill"></div></div>
    <div class="sub-muted" style="margin-bottom: 10px;"><strong>CRA Integrity Note:</strong> {esc(str(gate_result.get("bsi_remediation_note", "")))}</div>
    <div class="attest-box">
      <div><strong>CycloneDX 1.6 Canonical SHA-256 Attestation:</strong> <code id="attestDigest">{esc(attestation)}</code></div>
      <button type="button" onclick="copyDigest()">Copy SHA-256</button>
    </div>
  </section>

  {rp_html}

  <section class="card">
    <h2>License Contamination &amp; Transitive Provenance Findings</h2>
    <div class="controls">
      <input type="search" id="pkgSearch" class="search-input" placeholder="Filter by package, license, or provenance..." oninput="applyFilters()" />
      <div class="filter-bar">
        <button type="button" class="filter-btn active" data-sev="ALL" onclick="setSeverityFilter('ALL', this)">All</button>
        <button type="button" class="filter-btn" data-sev="BLOCK_CRITICAL" onclick="setSeverityFilter('BLOCK_CRITICAL', this)">Critical ({counts_new["BLOCK_CRITICAL"]})</button>
        <button type="button" class="filter-btn" data-sev="REVIEW_HIGH" onclick="setSeverityFilter('REVIEW_HIGH', this)">High ({counts_new["REVIEW_HIGH"]})</button>
        <button type="button" class="filter-btn" data-sev="REVIEW_MEDIUM" onclick="setSeverityFilter('REVIEW_MEDIUM', this)">Medium ({counts_new["REVIEW_MEDIUM"]})</button>
        <button type="button" class="filter-btn" data-sev="REVIEW_LOW" onclick="setSeverityFilter('REVIEW_LOW', this)">Low ({counts_new["REVIEW_LOW"]})</button>
      </div>
    </div>
    <div class="table-wrap">
      <table id="findingsTable">
        <thead>
          <tr><th>Package</th><th>Scope</th><th>SPDX Expression</th><th>Severity</th><th>Provenance Chain</th><th>Legal Risk &amp; Remediation</th></tr>
        </thead>
        <tbody>{"".join(finding_rows)}</tbody>
      </table>
    </div>
  </section>

  {dual_html}
  {allow_html}

  <footer>
    <strong>LicenseGate CRA v{esc(__version__)}</strong> &middot; Zero-Source-Upload Engine
    {f' &middot; <code>{esc(str(watermark))}</code>' if watermark else ''}
    &middot; {esc(LEGAL_DISCLAIMER_SHORT)}
  </footer>
</div>

<script id="licensegate-summary-json" type="application/json">{embedded_json}</script>
<script>
  let activeSeverity = 'ALL';
  function toggleTheme() {{
    const el = document.documentElement;
    const next = el.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    el.setAttribute('data-theme', next);
    try {{ localStorage.setItem('lgcra-theme', next); }} catch (e) {{}}
  }}
  (function initTheme() {{
    try {{
      const saved = localStorage.getItem('lgcra-theme');
      if (saved === 'light' || saved === 'dark') document.documentElement.setAttribute('data-theme', saved);
    }} catch (e) {{}}
  }})();
  function setSeverityFilter(sev, btn) {{
    activeSeverity = sev;
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    applyFilters();
  }}
  function applyFilters() {{
    const q = (document.getElementById('pkgSearch').value || '').toLowerCase().trim();
    document.querySelectorAll('#findingsTable tbody tr').forEach(tr => {{
      const sev = tr.getAttribute('data-severity');
      if (!sev) return;
      const hay = tr.getAttribute('data-search') || '';
      const okSev = activeSeverity === 'ALL' || sev === activeSeverity;
      const okTxt = !q || hay.includes(q);
      tr.style.display = (okSev && okTxt) ? '' : 'none';
    }});
  }}
  function downloadJsonSummary() {{
    const raw = document.getElementById('licensegate-summary-json').textContent;
    const blob = new Blob([raw], {{ type: 'application/json;charset=utf-8' }});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'licensegate_cra_audit_summary.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }}
  function copyDigest() {{
    const txt = document.getElementById('attestDigest').textContent;
    if (navigator.clipboard) navigator.clipboard.writeText(txt);
  }}
</script>
</body>
</html>
"""


def run_full_scan(
    head_content: Union[str, Dict[str, Any]],
    filename: str = "package-lock.json",
    ecosystem: str = "auto",
    base_content: Optional[Union[str, Dict[str, Any]]] = None,
    policy: Optional[PolicyConfig] = None,
    license_lookup: Optional[Dict[str, str]] = None,
    go_sum_text: Optional[str] = None,
    pr_title: Optional[str] = None,
    license_result: Optional[LicenseVerifyResult] = None,
    deterministic_serial: bool = False,
) -> Dict[str, Any]:
    """
    Unified high-level local scan orchestrator used by both CLI and Air-Gapped Appliance Server.
    Produces Gate Summary, EU CRA Completeness Audit, CycloneDX 1.6 SBOM, SARIF 2.1.0,
    Markdown PR report, and Zero-Egress HTML report — with Customer Watermark bound into all outputs.
    """
    t0 = time.perf_counter()
    pol = policy or PolicyConfig()

    root_head, comps_head = parse_lockfile_content(
        content=head_content,
        filename=filename,
        ecosystem=ecosystem,
        policy=pol,
        license_lookup=license_lookup,
        go_sum_text=go_sum_text,
    )
    expired_events = apply_policy_allowlist(comps_head, pol)
    cra_completeness = audit_cra_completeness(comps_head)

    comps_base: Optional[List[Component]] = None
    if base_content is not None:
        _, comps_base = parse_lockfile_content(
            content=base_content,
            filename=filename,
            ecosystem=ecosystem,
            policy=pol,
            license_lookup=license_lookup,
            go_sum_text=go_sum_text,
        )
        apply_policy_allowlist(comps_base, pol)

    sbom, digest = build_cyclonedx_1_6(
        root_head,
        comps_head,
        policy=pol,
        deterministic_serial=deterministic_serial,
        license_result=license_result,
        cra_completeness=cra_completeness,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    title = pr_title or f"Scan: {filename}"

    gate = evaluate_pr_gate(
        base_comps=comps_base,
        head_comps=comps_head,
        pr_title=title,
        policy=pol,
        sbom_attestation_sha256=digest,
        elapsed_ms=elapsed_ms,
        license_result=license_result,
        expired_allowlist_events=expired_events,
        cra_completeness=cra_completeness,
    )

    sarif = build_sarif_2_1_0(
        gate,
        artifact_uri=filename,
        cra_completeness=cra_completeness,
        license_result=license_result,
    )

    sbom_meta = {
        "bomFormat": sbom["bomFormat"],
        "specVersion": sbom["specVersion"],
        "serialNumber": sbom["serialNumber"],
        "timestamp": sbom["metadata"]["timestamp"],
        "componentCount": len(sbom["components"]),
        "attestationSha256": digest,
        "watermark": license_result.watermark if license_result else None,
    }
    html_report = render_html_audit_report(gate, sbom_summary=sbom_meta)

    return {
        "passed": gate["passed"],
        "exit_code": gate["exit_code"],
        "violations_count": gate["blocking_violations_count"],
        "watermark": gate["customer_watermark"],
        "sbom_attestation_sha256": digest,
        "gate": gate,
        "cra_completeness": cra_completeness,
        "cyclonedx_sbom": sbom,
        "sarif": sarif,
        "markdown": gate["markdown_report"],
        "html_report": html_report,
    }
