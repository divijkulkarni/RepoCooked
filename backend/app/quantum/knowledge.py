"""Migration categories derived from published standards. No cryptographic operations."""

from collections import Counter

VERSION = "2026.3"
REFERENCES = {
    "FIPS 203": "https://csrc.nist.gov/pubs/fips/203/final",
    "FIPS 204": "https://csrc.nist.gov/pubs/fips/204/final",
    "FIPS 205": "https://csrc.nist.gov/pubs/fips/205/final",
    "NIST hash policy": "https://csrc.nist.gov/projects/hash-functions/nist-policy-on-hash-functions",
    "NIST transition FAQ": "https://csrc.nist.gov/projects/post-quantum-cryptography/faqs",
}
STANDARDS = {"ML-KEM": "FIPS 203", "ML-DSA": "FIPS 204", "SLH-DSA": "FIPS 205"}
PUBLIC = {"RSA", "ECC", "ECDSA", "ECDH", "X25519", "Ed25519", "DSA", "DH"}
SYMMETRIC = {"AES", "ChaCha20", "SHA-2", "SHA-3", "HKDF", "PBKDF2", "scrypt", "HMAC"}
SIGN = "Test ML-DSA or SLH-DSA verification, signature sizes and trust-chain compatibility before rollout."
KEY = "Evaluate ML-KEM for key establishment through a supported protocol. Test interoperability and rollback. Assess data retention and capture exposure separately."
GENERAL = "Confirm the operation and provider before choosing a migration path."
LIMITS = [
    "Static evidence does not establish runtime use, conformance or quantum safety.",
    "Unknown providers, dynamic calls and unsupported files require review.",
    "Harvest-now-decrypt-later exposure requires separate evidence of data sensitivity, retention and capture.",
    "Classical configuration and implementation security are assessed separately.",
]


def classify(name, role):
    reference = "NIST transition FAQ"
    if name in {"SHA-1", "MD5"}:
        return (
            "classical-review",
            "NIST hash policy",
            "Confirm the purpose and review the current hash policy separately. This observation does not determine quantum exposure.",
        )
    if name in STANDARDS:
        return (
            "standardized",
            STANDARDS[name],
            "Confirm the implementation version, parameter set and deployment. Test interoperability.",
        )
    if name == "Hybrid":
        return (
            "hybrid",
            reference,
            "Confirm both components and protocol negotiation. Use a reviewed protocol profile and test downgrade handling.",
        )
    if name in PUBLIC:
        return (
            "transition",
            reference,
            SIGN
            if role == "signature"
            else KEY
            if role in {"key agreement", "key transport"}
            else GENERAL,
        )
    if name in SYMMETRIC:
        return (
            "symmetric-review",
            reference,
            "Confirm key or digest size and deployment policy. Review security margins separately from public-key migration.",
        )
    return "unknown", reference, GENERAL


def summarize(rows, stats):
    counts = Counter(r["category"] for r in rows)
    active = [
        r
        for r in rows
        if r["kind"] not in {"dependency", "import", "declaration", "implementation"}
        and r.get("usage")
        not in {"intentional fixture", "test", "fixture", "example", "documentation"}
        and r["category"] != "classical-review"
    ]
    weight = {
        "transition": 65,
        "symmetric-review": 20,
        "unknown": 45,
        "hybrid": 25,
        "standardized": 10,
    }
    costs = []
    for r in active:
        base = weight[r["category"]]
        if r["category"] == "transition" and r["role"] in {
            "key transport",
            "key agreement",
        }:
            base += 10
        if r["confidence"] != "high":
            base += 8
        costs.append(base)
    coverage = stats.get("fully_analyzed", stats["checked"]) / max(
        1, stats["eligible"] + stats["skipped"] + stats["unsupported"]
    )
    distributed = len({r["path"] for r in active if r["category"] == "transition"})
    penalties = {
        "migration": round(sum(costs) / max(1, len(costs))),
        "coverage": round(20 * (1 - coverage)),
        "coordination": min(10, 2 * max(0, distributed - 1)),
    }
    reasons = []
    if not any(
        r["category"] in {"transition", "standardized", "hybrid"} for r in active
    ):
        reasons.append("No qualifying public-key usage evidence")
    if stats["limited"] or stats["skipped"] or stats["unsupported"]:
        reasons.append("Incomplete file coverage")
    if stats.get("dependency_coverage") == "partial":
        reasons.append("Partial dependency graph")
    score = None if reasons else max(0, 100 - sum(penalties.values()))
    return dict(
        version=VERSION,
        unscored_reasons=reasons,
        evidence_confidence="limited"
        if reasons
        else "mixed"
        if counts["unknown"] or any(r["confidence"] != "high" for r in active)
        else "high",
        scorable_observations=len(active),
        counts=dict(counts),
        algorithms=dict(Counter(r["name"] for r in rows)),
        total=len(rows),
        score=score,
        penalties=penalties,
        transition_files=distributed,
        agility="Review shared provider boundaries"
        if distributed > 1
        else "Verify provider and algorithm configurability",
        references=REFERENCES,
        limitations=LIMITS,
        **stats,
    )
