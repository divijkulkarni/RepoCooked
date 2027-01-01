"""Offline evidence discovery. Only controlled labels leave the parser."""

import re
from pathlib import Path

from .knowledge import classify

LANG = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".java": "java",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".hpp": "cpp",
}
CONFIG = {".conf", ".cnf", ".ini", ".yaml", ".yml", ".toml", ".properties"}
PUBLIC_FILES = {".pem", ".crt", ".cer", ".pub"}
LIBS = {
    "cryptography",
    "pycryptodome",
    "openssl",
    "rustls",
    "ring",
    "rsa",
    "liboqs",
    "oqs",
    "node-forge",
    "crypto-js",
    "bouncycastle",
    "bcprov-jdk18on",
    "libsodium",
    "tweetnacl",
    "pqcrypto",
    "@noble/curves",
    "golang.org/x/crypto",
    "aws-lc-rs",
}
# Longest selectors first. Algorithms are recognized only at crypto-specific sites.
LABELS = [
    ("Hybrid", r"x25519[-_]?mlkem768|secp256r1mlkem768"),
    ("ML-KEM", r"ml[-_]?kem"),
    ("ML-DSA", r"ml[-_]?dsa"),
    ("SLH-DSA", r"slh[-_]?dsa"),
    ("ECDSA", r"ecdsa"),
    ("ECDH", r"ecdh"),
    ("Ed25519", r"ed25519"),
    ("X25519", r"x25519"),
    ("RSA", r"rsa"),
    ("DSA", r"(?<![a-z])dsa|withdsa$"),
    ("DH", r"diffiehellman|(?<![a-z])dh\b|^dh[_.]"),
    ("ECC", r"ellipticcurve|^ec[_.]|ec_key|^ec$"),
    ("AES", r"aes"),
    ("ChaCha20", r"chacha20"),
    ("HKDF", r"hkdf"),
    ("PBKDF2", r"pbkdf2"),
    ("scrypt", r"scrypt"),
    ("HMAC", r"hmac"),
    ("SHA-3", r"sha3(?:[-_]|$)"),
    ("SHA-2", r"sha[-_]?(224|256|384|512)"),
    ("SHA-1", r"sha[-_]?1\b"),
    ("MD5", r"md5\b"),
    ("TLS", r"tls|sslcontext|ssl\.|ssl_ctx"),
]
RULES = [(name, re.compile(pattern, re.IGNORECASE)) for name, pattern in LABELS]
PROBE = re.compile(
    rb"hashlib|crypto|openssl|rsa|ecd[hs]|elliptic|\.?ec\.|x25519|ed25519|dsa|diffie|dh[_.(]|sha|md5|aes|chacha|hmac|kdf|scrypt|kem|tls|ssl|cipher|signature|keypair|digest|keyagreement|oqs|evp_|bouncy|nacl",
    re.IGNORECASE,
)
SITE = re.compile(
    r"^(?:.*[.:])?(?:rsa|ec|dh|dsa|ecdsa|ecdh|x25519|ed25519|aes|sha1|md5|sha256|sha512|hashlib|hashes|hmac|scrypt|pbkdf2|hkdf|crypto|subtle|ssl|tls|ml_?kem|ml_?dsa|slh_?dsa|openssl|cipher|keyagreement|keypairgenerator|signature|messagedigest|secretkeyfactory|oqs)(?:[.:]|$)|^(?:evp_|rsa_|ec_key_|ssl_|tls_|generatekeypair|createcipher|createdecipher|createhash(?:$|[.:])|createhmac|creatediffiehellman|createecdh|pbkdf2|aesgcm|chacha20|sha(224|256|384|512)(?:$|[.:_])|mlkem|mldsa|slhdsa|rsaprivatekey|rsapublickey|sslcontext|ellipticcurve)",
    re.IGNORECASE,
)
IMPORT = re.compile(
    r"(?:\b(?:cryptography|crypto|hashlib|hmac|javax\.crypto|java\.security|openssl|rustls|pqcrypto|liboqs|oqs|ssl|tls|rsa)\b|bouncycastle)",
    re.IGNORECASE,
)
SELECT = re.compile(
    r"getinstance|generatekey|create(?:cipher|decipher|hash|hmac|ecdh)|keyagreement|subtle\.|newdigest|oqs\.|hashlib\.new|keypair|sslcontext",
    re.IGNORECASE,
)
CALLS = {
    "call",
    "call_expression",
    "method_invocation",
    "new_expression",
    "object_creation_expression",
    "macro_invocation",
}
IMPORTS = {
    "import_statement",
    "import_declaration",
    "import_from_statement",
    "import_spec",
    "use_declaration",
    "preproc_include",
}


def identify(value):
    return next((n for n, rx in RULES if rx.search(value)), None)


def row(name, kind, line, role="", confidence="high", evidence="API reference"):
    if not role:
        role = {
            "ML-KEM": "key agreement",
            "ECDH": "key agreement",
            "X25519": "key agreement",
            "DH": "key agreement",
            "ECDSA": "signature",
            "DSA": "signature",
            "Ed25519": "signature",
            "ML-DSA": "signature",
            "SLH-DSA": "signature",
            "SHA-2": "hash",
            "SHA-3": "hash",
            "HMAC": "authentication",
            "AES": "symmetric encryption",
            "ChaCha20": "symmetric encryption",
            "PBKDF2": "key derivation",
            "HKDF": "key derivation",
            "scrypt": "key derivation",
            "TLS": "transport",
        }.get(name, "confirm purpose")
    category, reference, advice = classify(name, role)
    if kind in {"import", "dependency"}:
        category = "unknown"
        advice = (
            "Trace actual API use and the owning dependency before planning migration."
        )
    return {
        "name": name,
        "kind": kind,
        "line": line,
        "role": role,
        "confidence": confidence,
        "evidence": evidence,
        "category": category,
        "reference": reference,
        "advice": advice,
    }


PARAM = re.compile(
    r"(?<![a-z0-9])(?:ml[-_]?kem[-_]?(?:512|768|1024)|ml[-_]?dsa[-_]?(?:44|65|87)|"
    r"slh[-_]?dsa[-_](?:pure[-_])?(?:sha2|shake)[-_](?:128|192|256)[fs])(?=$|[^a-z0-9])",
    re.IGNORECASE,
)
OQS = re.compile(r"^OQS_(?:SIG|KEM)_(?:alg_)?(?:ml_kem|ml_dsa|slh_dsa)_", re.IGNORECASE)


def parameter(text):
    match = PARAM.search(text)
    if not match:
        return None
    token = re.sub("[-_]", "", match[0].upper()).replace("PURE", "")
    return re.sub(
        r"^(MLKEM|MLDSA|SLHDSA)(SHA2|SHAKE)?(\d+)([SF]?)$",
        lambda m: (
            {"MLKEM": "ML-KEM", "MLDSA": "ML-DSA", "SLHDSA": "SLH-DSA"}[m[1]]
            + ("-" + m[2] if m[2] else "")
            + "-"
            + m[3]
            + m[4].lower()
        ),
        token,
    )


def oqs_symbol(text, kind, line):
    symbol = text.partition("(")[0].strip().lstrip("*")
    if not OQS.match(symbol):
        return None
    variant = parameter(symbol)
    name = identify(symbol)
    if (
        not variant
        or not name
        or not variant.startswith(name + "-")
        or (symbol.upper().startswith("OQS_KEM_") != (name == "ML-KEM"))
    ):
        return row("Unresolved OQS selector", kind, line, confidence="low")
    return dict(
        row(
            name,
            kind,
            line,
            confidence="medium" if kind != "call" else "high",
            evidence="liboqs " + kind,
        ),
        parameter=variant,
    )


def call(text, line, confidence):
    head, _, args = text.partition("(")
    head = head.strip().removeprefix("new ").replace("::", ".")
    if head in {"OQS_SIG_new", "OQS_KEM_new"}:
        selector = args.partition(")")[0].strip().strip(chr(34))
        if re.fullmatch(r"[A-Za-z0-9_-]+", selector):
            matched = oqs_symbol(selector, "call", line)
            if matched:
                if (head == "OQS_KEM_new") != (matched["name"] == "ML-KEM"):
                    return row(
                        "Unresolved OQS selector", "call", line, confidence="low"
                    )
                return matched
            variant = parameter(selector)
            if (
                variant
                and PARAM.fullmatch(selector)
                and (head == "OQS_KEM_new") == variant.startswith("ML-KEM")
            ):
                return dict(row(identify(variant), "call", line), parameter=variant)
        return row("Dynamic selection", "call", line, confidence="low")
    if OQS.match(head):
        return oqs_symbol(head, "call", line)
    if len(head) > 120 or not SITE.search(head):
        return None
    if head.lower().endswith((".log", ".print", ".debug")):
        return None
    name = identify(head)
    if head.lower().startswith(("ssl_ctx_set_cipher_list", "ssl_ctx_set_ciphersuites")):
        return row(
            "TLS",
            "configuration",
            line,
            confidence="medium",
            evidence="TLS cipher configuration",
        )
    if SELECT.search(head):
        match = re.search(r"""['"]([A-Za-z0-9_./+-]{2,64})['"]""", args)
        if match:
            name = identify(match[1]) or name
            if (
                head in {"oqs.Signature", "oqs.KeyEncapsulation"}
                and name
                in {
                    "ML-DSA",
                    "SLH-DSA",
                    "ML-KEM",
                }
                and (
                    not PARAM.fullmatch(match[1])
                    or (head == "oqs.KeyEncapsulation") != (name == "ML-KEM")
                )
            ):
                return row("Unresolved OQS selector", "call", line, confidence="low")
    if not name and not SELECT.search(head):
        return None
    role = ""
    if re.search("signature|signing|verify", head, re.IGNORECASE):
        role = "signature"
    elif re.search("agreement|ecdh|diffie", head, re.IGNORECASE):
        role = "key agreement"
    if not name:
        confidence = "low"
    item = row(name or "Dynamic selection", "call", line, role, confidence)
    variant = parameter(text)
    if variant and name and variant.startswith(name + "-"):
        item["parameter"] = variant
    return item


def public(data):
    # Never load private material or retain subjects, key bytes or fingerprints.
    if b"PRIVATE KEY" in data:
        return []
    cert = b"BEGIN CERTIFICATE" in data
    if (
        not cert
        and b"BEGIN PUBLIC KEY" not in data
        and b"BEGIN RSA PUBLIC KEY" not in data
        and not data.startswith(b"ssh-")
    ):
        return []
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    try:
        key = (
            x509.load_pem_x509_certificate(data).public_key()
            if cert
            else (
                ser.load_ssh_public_key(data)
                if data.startswith(b"ssh-")
                else ser.load_pem_public_key(data)
            )
        )
        # Provider class names differ across cryptography releases.
        families = (
            (ec.EllipticCurvePublicKey, "ECC"),
            (rsa.RSAPublicKey, "RSA"),
        )
        name = next((label for cls, label in families if isinstance(key, cls)), None)
        # Do not import deprecated interfaces to inspect unrelated keys.
        legacy = {"DHPublicKey": "DH", "DSAPublicKey": "DSA"}
        key_type = type(key).__name__
        name = name or legacy.get(key_type) or identify(key_type) or "Public key"
        bits = getattr(key, "key_size", None)
        return [
            row(
                name,
                "certificate" if cert else "public key",
                1,
                evidence=("X.509" if cert else "Public key")
                + (f" · {bits} bits" if bits else ""),
            )
        ]
    except (ValueError, TypeError, UnsupportedAlgorithm, OverflowError):
        return [
            row(
                "Unparsed public metadata",
                "metadata",
                1,
                confidence="low",
                evidence="Public header only",
            )
        ]


def discover(path, data, checkpoint):
    items, reason = discover_detailed(path, data, checkpoint)
    return items, bool(reason)


def config_rows(lines, checkpoint):
    rows = []
    for i, line in enumerate(lines, 1):
        if i % 256 == 0:
            checkpoint()
        if re.match(
            rb"^\s*(?:ssl_protocols|ssl_ciphers|tls_version|minprotocol|maxprotocol|tls_min_version|ssl_conf_command)\b",
            line,
            re.IGNORECASE,
        ):
            rows.append(
                row(
                    "TLS",
                    "configuration",
                    i,
                    confidence="medium",
                    evidence="Transport directive",
                )
            )
            if len(rows) >= 100:
                return rows, "file_observation_limit"
    return rows, None


def discover_detailed(path, data, checkpoint):
    """Return observations and one exclusive coverage reason per partial file."""
    ext = Path(path).suffix.lower()
    if ext in PUBLIC_FILES:
        metadata = public(data)
        return metadata, "unparsed_public_metadata" if any(
            r["kind"] == "metadata" for r in metadata
        ) else None
    if not PROBE.search(data):
        return [], None
    if ext in CONFIG:
        return config_rows(data.splitlines(), checkpoint)
    from app.intelligence.ast_parser import _TS_LANGUAGES

    grammar = _TS_LANGUAGES.get(LANG[ext])
    found = {}
    aliases = {}

    def add(item):
        if item:
            found[(item["line"], item["kind"], item["name"], item.get("parameter"))] = (
                item
            )

    if grammar is None:
        # Restricted fallback. No matching against arbitrary prose or string literals.
        for i, line in enumerate(data.splitlines(), 1):
            if i % 256 == 0:
                checkpoint()
            match = re.match(
                rb"^\s*(?:[\w]+[ \t]*=[ \t]*)?([\w.:]{2,100}\([^)]{0,160}\))",
                line[:300],
            )
            if match:
                add(call(match[1].decode("utf8", "ignore"), i, "low"))
            if len(found) >= 100:
                break
        return list(found.values()), "grammar_unavailable"
    from tree_sitter import Parser

    tree = Parser(grammar).parse(data)
    cursor = tree.walk()
    for n in range(80000):
        if n % 512 == 0:
            checkpoint()
        node = cursor.node
        kind = node.type
        if kind in {"function_declarator", "preproc_def"} and ext in {
            ".c",
            ".h",
            ".cpp",
            ".cc",
            ".hpp",
        }:
            field = "name" if kind == "preproc_def" else "declarator"
            symbol = node.child_by_field_name(field)
            if symbol and symbol.type == "identifier":
                prefix = data[
                    symbol.start_byte : min(symbol.end_byte, symbol.start_byte + 155)
                ].decode("ascii", "ignore")
                parent = node.parent
                if parent and parent.type == "pointer_declarator":
                    parent = parent.parent
                label = (
                    "implementation"
                    if parent and parent.type == "function_definition"
                    else "declaration"
                )
                add(oqs_symbol(prefix, label, symbol.start_point[0] + 1))
        elif kind in CALLS or kind in IMPORTS:
            text = data[
                node.start_byte : min(node.end_byte, node.start_byte + 320)
            ].decode("utf8", "ignore")
            line = node.start_point[0] + 1
            if kind in IMPORTS or text.startswith("require("):
                if ext == ".py" and IMPORT.search(text):
                    for lib, alias in re.findall(
                        r"\b(rsa|dsa|ec|dh|hashlib|ssl|hmac)\s+as\s+(\w+)\b", text
                    ):
                        aliases[alias] = lib
                if IMPORT.search(text):
                    add(
                        row(
                            identify(text)
                            or (
                                "liboqs"
                                if re.search(r"\boqs\b", text, re.IGNORECASE)
                                else "OpenSSL"
                                if re.search(r"\bopenssl\b", text, re.IGNORECASE)
                                else "hashlib"
                                if re.search(r"\bhashlib\b", text)
                                else "cryptography"
                                if re.search(r"\bcryptography\b", text)
                                else "Crypto library"
                            ),
                            "import",
                            line,
                            "library import",
                            "medium",
                            "Import declaration",
                        )
                    )
            elif "(" in text:
                prefix, sep, tail = text.partition(".")
                alias = prefix in aliases
                if alias:
                    text = aliases[prefix] + sep + tail
                add(
                    call(
                        text,
                        line,
                        "medium" if tree.root_node.has_error or alias else "high",
                    )
                )
        if len(found) >= 100:
            return (
                list(found.values()),
                "syntax_and_file_observation_limit"
                if tree.root_node.has_error
                else "file_observation_limit",
            )
        if cursor.goto_first_child():
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return list(
                    found.values()
                ), "syntax_recovery" if tree.root_node.has_error else None
    return list(
        found.values()
    ), "syntax_and_node_limit" if tree.root_node.has_error else "node_limit"
