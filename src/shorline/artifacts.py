from __future__ import annotations

import base64
import binascii
import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from shorline.classifier import DEFAULT_EXPOSURE, DEFAULT_SEVERITY
from shorline.ids import stable_finding_id
from shorline.models import Evidence, Finding, InventoryItem, Location
from shorline.registry import Registry

SIZE_CAP_BYTES = 1024 * 1024
IGNORED_DIRECTORIES = {".git", "target", "node_modules", ".venv", "venv", "__pycache__", "vendor"}
KEY_EXTENSIONS = {".pem", ".crt", ".cer", ".key", ".der", ".pub"}
KEY_FILENAMES = {"authorized_keys", "known_hosts", "id_rsa", "id_ecdsa", "id_ed25519"}
CONFIG_EXTENSIONS = {".conf", ".cfg", ".cnf", ".yaml", ".yml"}
CONFIG_FILENAMES = {"nginx.conf", "haproxy.cfg", "openssl.cnf", "envoy.yaml", "envoy.yml"}


class ArtifactScanError(RuntimeError):
    pass


@dataclass(frozen=True)
class DerNode:
    tag: int
    value: bytes
    start: int
    end: int


@dataclass(frozen=True)
class KeyFacts:
    algorithm: str
    function: str
    label: str
    bits: int | None = None
    weak_digest: str | None = None
    pq: bool = False


@dataclass(frozen=True)
class Observation:
    algorithm: str
    function: str
    class_name: str
    path: str
    line: int
    label: str
    artifact: str
    confidence: str = "high"
    agility: tuple[str, ...] = ()


OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_ED25519 = "1.3.101.112"
OID_X25519 = "1.3.101.110"

CURVE_ALGORITHMS = {
    "1.2.840.10045.3.1.7": ("ecdsa-p256", "ECDSA-P256", 256),
    "1.3.132.0.34": ("ecdsa-p384", "ECDSA-P384", 384),
    "1.3.132.0.35": ("ecdsa-p521", "ECDSA-P521", 521),
    "1.3.132.0.10": ("ecdsa-secp256k1", "ECDSA-secp256k1", 256),
}

PQ_KEY_OIDS = {
    "2.16.840.1.101.3.4.4.1": ("ml-kem-512", "ML-KEM-512", "kem"),
    "2.16.840.1.101.3.4.4.2": ("ml-kem-768", "ML-KEM-768", "kem"),
    "2.16.840.1.101.3.4.4.3": ("ml-kem-1024", "ML-KEM-1024", "kem"),
    "2.16.840.1.101.3.4.3.17": ("ml-dsa-44", "ML-DSA-44", "signature"),
    "2.16.840.1.101.3.4.3.18": ("ml-dsa-65", "ML-DSA-65", "signature"),
    "2.16.840.1.101.3.4.3.19": ("ml-dsa-87", "ML-DSA-87", "signature"),
}

WEAK_SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.4": "md5",
    "1.2.840.113549.1.1.5": "sha1",
    "1.2.840.10045.4.1": "sha1",
}

SSH_ALGORITHMS = {
    "ssh-rsa": ("rsa-sign", "RSA", "signature"),
    "ssh-ed25519": ("ed25519", "Ed25519", "signature"),
    "ecdsa-sha2-nistp256": ("ecdsa-p256", "ECDSA-P256", "signature"),
    "ecdsa-sha2-nistp384": ("ecdsa-p384", "ECDSA-P384", "signature"),
    "ecdsa-sha2-nistp521": ("ecdsa-p521", "ECDSA-P521", "signature"),
    "sk-ssh-ed25519@openssh.com": ("ed25519", "Ed25519", "signature"),
    "sk-ecdsa-sha2-nistp256@openssh.com": ("ecdsa-p256", "ECDSA-P256", "signature"),
}


TLS_GROUPS = {
    "x25519": ("x25519", "key-establishment", "X25519"),
    "prime256v1": ("ecdh-p256", "key-establishment", "ECDH-P256"),
    "secp256r1": ("ecdh-p256", "key-establishment", "ECDH-P256"),
    "p-256": ("ecdh-p256", "key-establishment", "ECDH-P256"),
    "secp384r1": ("ecdh-p384", "key-establishment", "ECDH-P384"),
    "p-384": ("ecdh-p384", "key-establishment", "ECDH-P384"),
    "secp521r1": ("ecdh-p521", "key-establishment", "ECDH-P521"),
    "p-521": ("ecdh-p521", "key-establishment", "ECDH-P521"),
}

TLS_GROUP_DIRECTIVES = (
    re.compile(r"ssl_ecdh_curve\s+([^;#]+)", re.IGNORECASE),
    re.compile(r"(?:^|\s)(?:groups|curves)\s*=\s*([^;#]+)", re.IGNORECASE),
    re.compile(r"ssl-default-(?:bind|server)-curves\s+([^;#]+)", re.IGNORECASE),
    re.compile(r"ecdh_curves\s*:\s*\[?([^\]#]+)", re.IGNORECASE),
)


def _read_length(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    count = first & 0x7F
    if count == 0 or count > 4 or offset + count > len(data):
        raise ValueError("invalid DER length")
    return int.from_bytes(data[offset:offset + count], "big"), offset + count


def _read_node(data: bytes, offset: int = 0) -> DerNode:
    if offset >= len(data):
        raise ValueError("truncated DER value")
    start = offset
    tag = data[offset]
    offset += 1
    length, offset = _read_length(data, offset)
    end = offset + length
    if end > len(data):
        raise ValueError("truncated DER content")
    return DerNode(tag=tag, value=data[offset:end], start=start, end=end)


def _children(node: DerNode) -> list[DerNode]:
    values = []
    offset = 0
    while offset < len(node.value):
        child = _read_node(node.value, offset)
        values.append(child)
        offset = child.end
    if offset != len(node.value):
        raise ValueError("invalid DER child boundary")
    return values


def _decode_oid(value: bytes) -> str:
    if not value:
        raise ValueError("empty OID")
    first = value[0]
    parts = [str(min(first // 40, 2)), str(first - 40 * min(first // 40, 2))]
    number = 0
    for byte in value[1:]:
        number = (number << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(number))
            number = 0
    if number:
        raise ValueError("truncated OID")
    return ".".join(parts)


def _algorithm_identifier(node: DerNode) -> tuple[str, DerNode | None]:
    if node.tag != 0x30:
        raise ValueError("algorithm identifier is not a sequence")
    values = _children(node)
    if not values or values[0].tag != 0x06:
        raise ValueError("algorithm identifier has no OID")
    return _decode_oid(values[0].value), values[1] if len(values) > 1 else None


def _bit_string_payload(node: DerNode) -> bytes:
    if node.tag != 0x03 or not node.value or node.value[0] != 0:
        raise ValueError("unsupported DER bit string")
    return node.value[1:]


def _int_bits(data: bytes) -> int:
    stripped = data.lstrip(b"\x00")
    return int.from_bytes(stripped or b"\x00", "big").bit_length()


def _facts_for_algorithm(algorithm_oid: str, parameter: DerNode | None, public_key: bytes) -> KeyFacts:
    if algorithm_oid == OID_RSA_ENCRYPTION:
        bits = None
        try:
            key_node = _read_node(public_key)
            if key_node.tag == 0x30 and key_node.end == len(public_key):
                values = _children(key_node)
                if values and values[0].tag == 0x02:
                    bits = _int_bits(values[0].value)
        except ValueError:
            pass
        label = f"RSA-{bits}" if bits else "RSA"
        return KeyFacts("rsa-sign", "signature", label, bits)
    if algorithm_oid == OID_EC_PUBLIC_KEY:
        curve_oid = None
        if parameter is not None and parameter.tag == 0x06:
            curve_oid = _decode_oid(parameter.value)
        if curve_oid in CURVE_ALGORITHMS:
            algorithm, label, bits = CURVE_ALGORITHMS[curve_oid]
            return KeyFacts(algorithm, "signature", label, bits)
        return KeyFacts("unresolved-crypto", "other", "ECDSA")
    if algorithm_oid == OID_ED25519:
        return KeyFacts("ed25519", "signature", "Ed25519", 256)
    if algorithm_oid == OID_X25519:
        return KeyFacts("x25519", "key-establishment", "X25519", 256)
    if algorithm_oid in PQ_KEY_OIDS:
        algorithm, label, function = PQ_KEY_OIDS[algorithm_oid]
        return KeyFacts(algorithm, function, label, pq=True)
    return KeyFacts("unresolved-crypto", "other", "unresolved cryptographic algorithm")


def _facts_from_spki_node(node: DerNode) -> KeyFacts:
    if node.tag != 0x30:
        raise ValueError("public key is not a sequence")
    values = _children(node)
    if len(values) != 2:
        raise ValueError("public key does not have two fields")
    algorithm_oid, parameter = _algorithm_identifier(values[0])
    return _facts_for_algorithm(algorithm_oid, parameter, _bit_string_payload(values[1]))


def _parse_spki(data: bytes) -> KeyFacts:
    root = _read_node(data)
    if root.end != len(data):
        raise ValueError("public key is not one DER sequence")
    return _facts_from_spki_node(root)


DER_SEARCH_DEPTH_CAP = 32
DER_SEARCH_NODE_CAP = 10000


def _find_spki(node: DerNode) -> KeyFacts | None:
    if node.tag != 0x30:
        return None
    pending = [(node, 0)]
    visited = 0
    while pending:
        current, depth = pending.pop()
        if depth > DER_SEARCH_DEPTH_CAP or visited >= DER_SEARCH_NODE_CAP:
            return None
        visited += 1
        try:
            children = _children(current)
        except ValueError:
            continue
        nested_sequences = []
        for child in children:
            if child.tag != 0x30:
                continue
            try:
                return _facts_from_spki_node(child)
            except ValueError:
                nested_sequences.append(child)
        pending.extend((child, depth + 1) for child in reversed(nested_sequences))
    return None


def _parse_certificate(data: bytes) -> tuple[KeyFacts, str | None]:
    root = _read_node(data)
    if root.tag != 0x30 or root.end != len(data):
        raise ValueError("certificate is not one DER sequence")
    values = _children(root)
    if len(values) != 3:
        raise ValueError("certificate does not have three outer fields")
    facts = _find_spki(values[0])
    if facts is None:
        raise ValueError("certificate public key not found")
    weak_digest = None
    try:
        signature_oid, _parameter = _algorithm_identifier(values[1])
        weak_digest = WEAK_SIGNATURE_OIDS.get(signature_oid)
    except ValueError:
        pass
    return facts, weak_digest


def _parse_pkcs8(data: bytes) -> KeyFacts:
    root = _read_node(data)
    if root.tag != 0x30 or root.end != len(data):
        raise ValueError("private key is not one DER sequence")
    values = _children(root)
    if len(values) < 3 or values[0].tag != 0x02 or values[2].tag != 0x04:
        raise ValueError("private key does not have PKCS8 fields")
    algorithm_oid, parameter = _algorithm_identifier(values[1])
    public_key = b""
    if algorithm_oid == OID_RSA_ENCRYPTION and values[2].tag == 0x04:
        try:
            rsa_key = _read_node(values[2].value)
            rsa_values = _children(rsa_key)
            if len(rsa_values) > 1 and rsa_values[1].tag == 0x02:
                bits = _int_bits(rsa_values[1].value)
                return KeyFacts("rsa-sign", "signature", f"RSA-{bits}", bits)
        except ValueError:
            pass
    return _facts_for_algorithm(algorithm_oid, parameter, public_key)


def _parse_rsa_private_key(data: bytes) -> KeyFacts:
    root = _read_node(data)
    if root.tag != 0x30 or root.end != len(data):
        raise ValueError("RSA private key is not one DER sequence")
    values = _children(root)
    if len(values) < 2 or values[1].tag != 0x02:
        raise ValueError("RSA private key modulus not found")
    bits = _int_bits(values[1].value)
    return KeyFacts("rsa-sign", "signature", f"RSA-{bits}", bits)


def _parse_ec_private_key(data: bytes) -> KeyFacts:
    root = _read_node(data)
    if root.tag != 0x30 or root.end != len(data):
        raise ValueError("EC private key is not one DER sequence")
    values = _children(root)
    if len(values) < 2 or values[0].tag != 0x02 or values[1].tag != 0x04:
        raise ValueError("EC private key does not have SEC1 fields")
    for child in values:
        if child.tag != 0xA0:
            continue
        try:
            nested = _read_node(child.value)
            if nested.tag == 0x06:
                curve_oid = _decode_oid(nested.value)
                if curve_oid in CURVE_ALGORITHMS:
                    algorithm, label, bits = CURVE_ALGORITHMS[curve_oid]
                    return KeyFacts(algorithm, "signature", label, bits)
        except ValueError:
            continue
    return KeyFacts("unresolved-crypto", "other", "ECDSA")


def _read_ssh_string(data: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise ValueError("truncated OpenSSH string")
    length = int.from_bytes(data[offset:offset + 4], "big")
    offset += 4
    if length > len(data) - offset:
        raise ValueError("truncated OpenSSH string content")
    return data[offset:offset + length], offset + length


def _ssh_facts(blob: bytes) -> KeyFacts:
    key_type, offset = _read_ssh_string(blob, 0)
    name = key_type.decode("ascii", "ignore")
    if name not in SSH_ALGORITHMS:
        raise ValueError("unknown OpenSSH key type")
    algorithm, label, function = SSH_ALGORITHMS[name]
    bits = None
    if name == "ssh-rsa":
        _exponent, offset = _read_ssh_string(blob, offset)
        modulus, _offset = _read_ssh_string(blob, offset)
        bits = _int_bits(modulus)
        label = f"RSA-{bits}" if bits else "RSA"
    return KeyFacts(algorithm, function, label, bits)


def _parse_openssh_private(data: bytes) -> KeyFacts:
    prefix = b"openssh-key-v1\x00"
    if not data.startswith(prefix):
        raise ValueError("not an OpenSSH private key")
    offset = len(prefix)
    _cipher, offset = _read_ssh_string(data, offset)
    _kdf, offset = _read_ssh_string(data, offset)
    _kdf_options, offset = _read_ssh_string(data, offset)
    if offset + 4 > len(data):
        raise ValueError("truncated OpenSSH key count")
    count = int.from_bytes(data[offset:offset + 4], "big")
    offset += 4
    if count < 1:
        raise ValueError("OpenSSH private key has no public key")
    public_blob, _offset = _read_ssh_string(data, offset)
    return _ssh_facts(public_blob)


def _pem_blocks(text: str) -> list[tuple[str, bytes, int]]:
    blocks = []
    label = None
    start_line = 0
    lines: list[str] = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if label is None:
            match = re.fullmatch(r"-----BEGIN ([A-Z0-9][A-Z0-9 ]*)-----", stripped)
            if match:
                label = match.group(1)
                start_line = number
                lines = []
            continue
        if stripped == f"-----END {label}-----":
            try:
                blocks.append((label, base64.b64decode("".join(lines), validate=True), start_line))
            except (ValueError, binascii.Error):
                pass
            label = None
            lines = []
            continue
        if re.fullmatch(r"[A-Za-z0-9+/=]+", stripped):
            lines.append(stripped)
    return blocks


def _class_for_key(facts: KeyFacts, artifact: str) -> str:
    if facts.pq:
        return "Q0"
    if facts.algorithm == "unresolved-crypto":
        return "Q10"
    if artifact == "certificate":
        return "Q6" if facts.function == "signature" else "Q2"
    if facts.function == "key-establishment":
        return "Q2"
    return "Q5"


def _observations_for_key(facts: KeyFacts, artifact: str, path: str, line: int, weak_digest: str | None = None) -> list[Observation]:
    observations = []
    if weak_digest in {"md5", "sha1"}:
        observations.append(Observation(
            algorithm=weak_digest,
            function="hash",
            class_name="Q1",
            path=path,
            line=line,
            label={"md5": "MD5", "sha1": "SHA-1"}[weak_digest],
            artifact=artifact,
        ))
    weak_rsa = facts.algorithm.startswith("rsa-") and facts.bits is not None and facts.bits < 2048
    if weak_rsa:
        observations.append(Observation(
            algorithm=facts.algorithm,
            function=facts.function,
            class_name="Q1",
            path=path,
            line=line,
            label=facts.label,
            artifact=artifact,
        ))
    observations.append(Observation(
        algorithm=facts.algorithm,
        function=facts.function,
        class_name=_class_for_key(facts, artifact),
        path=path,
        line=line,
        label=facts.label,
        artifact=artifact,
    ))
    return observations


def _parse_der_key(label: str, data: bytes, path: str, line: int) -> list[Observation]:
    try:
        if label == "CERTIFICATE" or label is None:
            facts, weak_digest = _parse_certificate(data)
            return _observations_for_key(facts, "certificate", path, line, weak_digest)
        if label == "PUBLIC KEY":
            return _observations_for_key(_parse_spki(data), "public-key", path, line)
        if label == "RSA PUBLIC KEY":
            root = _read_node(data)
            values = _children(root)
            if values and values[0].tag == 0x02:
                bits = _int_bits(values[0].value)
                facts = KeyFacts("rsa-sign", "signature", f"RSA-{bits}", bits)
                return _observations_for_key(facts, "public-key", path, line)
        if label == "PRIVATE KEY":
            return _observations_for_key(_parse_pkcs8(data), "private-key", path, line)
        if label == "RSA PRIVATE KEY":
            return _observations_for_key(_parse_rsa_private_key(data), "private-key", path, line)
        if label == "EC PRIVATE KEY":
            return _observations_for_key(_parse_ec_private_key(data), "private-key", path, line)
        if label == "OPENSSH PRIVATE KEY":
            return _observations_for_key(_parse_openssh_private(data), "private-key", path, line)
    except ValueError:
        return []
    return []


def _parse_key_file(data: bytes, path: str) -> list[Observation]:
    observations = []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = ""
    if text:
        for label, der, line in _pem_blocks(text):
            observations.extend(_parse_der_key(label, der, path, line))
        if observations:
            return observations
    suffix = Path(path).suffix.lower()
    if suffix in KEY_EXTENSIONS:
        for label in (None, "PUBLIC KEY", "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"):
            parsed = _parse_der_key(label, data, path, 1)
            if parsed:
                observations.extend(parsed)
                break
    return observations


def _openssh_public_observations(text: str, path: str) -> list[Observation]:
    observations = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        tokens = stripped.split()
        for index, token in enumerate(tokens):
            if token not in SSH_ALGORITHMS or index + 1 >= len(tokens):
                continue
            try:
                blob = base64.b64decode(tokens[index + 1], validate=True)
                facts = _ssh_facts(blob)
            except (ValueError, binascii.Error):
                continue
            observations.extend(_observations_for_key(facts, "openssh-public-key", path, number))
            break
    return observations


def _is_candidate(path: Path) -> bool:
    name = path.name.lower()
    suffix = path.suffix.lower()
    return (
        suffix in KEY_EXTENSIONS
        or name in KEY_FILENAMES
        or suffix in CONFIG_EXTENSIONS
        or name in CONFIG_FILENAMES
        or suffix == ""
    )


def _artifact_files(root: Path, excluded: Callable[[str], bool] | None = None) -> list[Path]:
    found = []
    errors = []

    def record(error: OSError) -> None:
        errors.append(error)

    for directory, dirnames, filenames in os.walk(root, followlinks=False, onerror=record):
        dirnames[:] = sorted(
            name for name in dirnames
            if name not in IGNORED_DIRECTORIES and not (Path(directory) / name).is_symlink()
        )
        for filename in sorted(filenames):
            candidate = Path(directory) / filename
            if candidate.is_symlink() or not _is_candidate(candidate):
                continue
            if excluded is not None and excluded(candidate.relative_to(root).as_posix()):
                continue
            try:
                metadata = candidate.stat()
                if stat.S_ISREG(metadata.st_mode) and metadata.st_size <= SIZE_CAP_BYTES and candidate.resolve().is_relative_to(root):
                    found.append(candidate)
            except OSError as exc:
                errors.append(exc)
    if errors:
        raise ArtifactScanError("cannot discover artifact files under {}: {}".format(root, "; ".join(str(error) for error in errors)))
    return sorted(found, key=lambda path: path.relative_to(root).as_posix())


def _tls_group_values(line: str) -> list[str]:
    for pattern in TLS_GROUP_DIRECTIVES:
        match = pattern.search(line)
        if match:
            raw = match.group(1)
            return [part.strip().strip("'\"[],;") for part in re.split(r"[:,\s]+", raw) if part.strip().strip("'\"[],;")]
    return []


def _canonical_tls_group(group: str) -> str:
    return re.sub(r"[^a-z0-9]", "", group.lower())


def _cipher_list_text(line: str) -> str:
    match = re.search(
        r"(?:SSL-DEFAULT-(?:BIND|SERVER)-CIPHERS|SSL_CIPHERS|CIPHERSTRING|CIPHERS\b)\s*(?:=\s*)?\s*([^;]+)",
        line,
        re.IGNORECASE,
    )
    if not match:
        return ""
    raw = match.group(1).strip()
    if raw[:1] in {"'", '"'}:
        quote = raw[0]
        end = raw.find(quote, 1)
        return raw[1:end] if end > 0 else raw[1:]
    return raw.split(None, 1)[0] if raw else ""


def _weak_cipher_algorithms(token: str) -> set[str]:
    upper = token.upper().lstrip("!-+")
    weak = set()
    if "RC4" in upper:
        weak.add("rc4")
    if "3DES" in upper or "DES-CBC3" in upper:
        weak.add("3des")
    if re.search(r"(?<![A-Z0-9])SHA1?(?![A-Z0-9])", upper):
        weak.add("sha1")
    return weak


def _cipher_selector_matches(token: str, selector: str) -> bool:
    if token.upper() == selector.upper():
        return True
    return bool(_weak_cipher_algorithms(token) & _weak_cipher_algorithms(selector))


def _enabled_cipher_tokens(cipher_list: str) -> list[str]:
    enabled: list[str] = []
    banned: list[str] = []
    for raw_token in re.split(r"[:,\s]+", cipher_list):
        token = raw_token.strip().strip("'\"[],;")
        if not token:
            continue
        operator = token[0] if token[0] in "!-+" else ""
        body = token[1:] if operator else token
        if not body:
            continue
        if operator == "!":
            enabled = [item for item in enabled if not _cipher_selector_matches(item, body)]
            banned.append(body)
            continue
        if operator == "-":
            enabled = [item for item in enabled if not _cipher_selector_matches(item, body)]
            continue
        if any(_cipher_selector_matches(body, selector) for selector in banned):
            continue
        if body not in enabled:
            enabled.append(body)
    return enabled


def _tls_config_observations(text: str, path: str) -> list[Observation]:
    observations = []
    for number, original_line in enumerate(text.splitlines(), 1):
        line = original_line.split("#", 1)[0].strip()
        if not line:
            continue
        groups = _tls_group_values(line)
        if groups:
            normalized = [group.lower().replace("_", "-") for group in groups]
            canonical = [_canonical_tls_group(group) for group in groups]
            exact_hybrid_index = next((index for index, group in enumerate(canonical) if group == "x25519mlkem768"), None)
            hybrid_index = exact_hybrid_index if exact_hybrid_index is not None else next((index for index, group in enumerate(canonical) if "mlkem" in group), None)
            if exact_hybrid_index is not None:
                observations.append(Observation(
                    algorithm="x25519mlkem768",
                    function="key-establishment",
                    class_name="Q4",
                    path=path,
                    line=number,
                    label="X25519MLKEM768",
                    artifact="tls-config",
                ))
            elif hybrid_index is not None:
                observations.append(Observation(
                    algorithm="unresolved-crypto",
                    function="other",
                    class_name="Q10",
                    path=path,
                    line=number,
                    label=groups[hybrid_index],
                    artifact="tls-config",
                    confidence="low",
                ))
            else:
                seen = set()
                for group in normalized:
                    if group not in TLS_GROUPS or group in seen:
                        continue
                    seen.add(group)
                    algorithm, function, label = TLS_GROUPS[group]
                    observations.append(Observation(
                        algorithm=algorithm,
                        function=function,
                        class_name="Q3",
                        path=path,
                        line=number,
                        label=label,
                        artifact="tls-config",
                        agility=("A7",),
                    ))
        upper = line.upper()
        version_directive = re.search(
            r"(?:SSL_PROTOCOLS|SSL-DEFAULT-(?:BIND|SERVER)-OPTIONS|SSLVERSION|MIN[_-]VERSION|MIN[_-]?PROTOCOL|MAX[_-]?PROTOCOL)",
            upper,
        )
        if version_directive and re.search(r"TLSV1(?:\.0|\.1)?(?!\d|\.)", upper):
            observations.append(Observation(
                algorithm="unresolved-crypto",
                function="other",
                class_name="Q1",
                path=path,
                line=number,
                label="TLS 1.0/1.1",
                artifact="tls-config",
            ))
        cipher_list = _cipher_list_text(line)
        if cipher_list:
            enabled = _enabled_cipher_tokens(cipher_list)
            weak = set().union(*(_weak_cipher_algorithms(token) for token in enabled)) if enabled else set()
            cipher_observations = []
            if "3des" in weak:
                cipher_observations.append(("3des", "block-cipher", "3DES"))
            if "rc4" in weak:
                cipher_observations.append(("rc4", "stream-cipher", "RC4"))
            if "sha1" in weak:
                cipher_observations.append(("sha1", "hash", "SHA-1"))
            for algorithm, function, label in cipher_observations:
                observations.append(Observation(
                    algorithm=algorithm,
                    function=function,
                    class_name="Q1",
                    path=path,
                    line=number,
                    label=label,
                    artifact="tls-config",
                ))
    return observations


def _finding(observation: Observation, registry: Registry) -> Finding:
    artifact_text = observation.artifact.replace("-", " ")
    if observation.artifact == "tls-config" and observation.class_name == "Q3":
        note = f"{observation.label} is pinned as a classical-only TLS key exchange group"
    elif observation.artifact == "tls-config" and observation.class_name == "Q4":
        note = f"{observation.label} enables a hybrid post-quantum TLS key exchange group"
    elif observation.artifact == "tls-config" and observation.class_name == "Q1":
        note = f"{observation.label} in TLS configuration is classically weak"
    elif observation.class_name == "Q1" and observation.artifact == "certificate" and observation.algorithm in {"md5", "sha1"}:
        note = f"{observation.label} signature digest in a {artifact_text} is classically weak"
    elif observation.class_name == "Q1":
        note = f"{observation.label} in a {artifact_text} is classically weak"
    elif observation.class_name == "Q0":
        note = f"{observation.label} in a {artifact_text} is post-quantum inventory"
    elif observation.class_name == "Q6":
        note = f"{observation.label} certificate is a long-lived signed artifact"
    elif observation.class_name == "Q2":
        note = f"{observation.label} key establishment material is harvest-now decrypt-later exposed"
    elif observation.class_name == "Q10":
        note = f"cryptographic algorithm in a {artifact_text} could not be resolved"
    else:
        note = f"{observation.label} key is a long-lived identity key"
    rule_id = "shl.artifact.{}.{}.{}".format(
        observation.class_name.lower(),
        observation.artifact.replace("-", "_"),
        observation.algorithm.replace("-", "_"),
    )
    entry = registry.entries.get(observation.algorithm)
    location = Location(path=observation.path, line=observation.line)
    detail = f"{observation.label} {observation.artifact.replace('-', ' ')}"
    return Finding(
        id=stable_finding_id(rule_id, observation.path, observation.algorithm),
        rule_id=rule_id,
        class_name=observation.class_name,
        agility=list(observation.agility),
        exposure=DEFAULT_EXPOSURE.get(observation.class_name, "undetermined"),
        severity=DEFAULT_SEVERITY.get(observation.class_name, "low"),
        confidence=observation.confidence,
        algorithm=observation.algorithm,
        function=observation.function,
        locations=[location],
        evidence=[Evidence(source="D5", location=f"{observation.path}:{observation.line}", note=detail)],
        context="undeclared",
        refs=entry.refs if entry else [],
        note=note,
        ecosystem="artifact",
    )


def scan_artifacts(
    scan_root: Path,
    registry: Registry,
    excluded: Callable[[str], bool] | None = None,
) -> tuple[list[Finding], list[InventoryItem]]:
    root = scan_root.resolve()
    observations: list[Observation] = []
    for path in _artifact_files(root, excluded):
        relative = path.relative_to(root).as_posix()
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise ArtifactScanError(f"cannot read artifact file {path}: {exc}") from exc
        observations.extend(_parse_key_file(data, relative))
        suffix = path.suffix.lower()
        if suffix in CONFIG_EXTENSIONS or path.name.lower() in CONFIG_FILENAMES:
            try:
                observations.extend(_tls_config_observations(data.decode("utf-8"), relative))
            except UnicodeDecodeError:
                pass
        if suffix == ".pub" or path.name.lower() in {"authorized_keys", "known_hosts"}:
            try:
                observations.extend(_openssh_public_observations(data.decode("utf-8"), relative))
            except UnicodeDecodeError:
                continue
    findings = [_finding(observation, registry) for observation in observations]
    inventory = [
        InventoryItem(
            algorithm=finding.algorithm,
            function=finding.function,
            locations=finding.locations,
            ecosystem="artifact",
        )
        for finding in findings
    ]
    return findings, inventory
