"""Pure-Python X.509 DER TLS certificate inspector (works even with verify_mode=CERT_NONE)."""

import hashlib
import ipaddress
import socket
import ssl
from typing import Any, Dict, List, Tuple


OID_LABELS = {
    b"\x55\x04\x03": "CN",
    b"\x55\x04\x0a": "O",
    b"\x55\x04\x0b": "OU",
    b"\x55\x04\x06": "C",
    b"\x55\x04\x08": "ST",
    b"\x55\x04\x07": "L",
}
OID_SAN = b"\x55\x1d\x11"


def _read_tlv(buf: bytes, offset: int) -> Tuple[int, bytes, int]:
    if offset >= len(buf):
        raise ValueError("ASN.1 EOF")
    tag = buf[offset]
    offset += 1
    length = buf[offset]
    offset += 1
    if length & 0x80:
        num_bytes = length & 0x7F
        length = int.from_bytes(buf[offset : offset + num_bytes], "big")
        offset += num_bytes
    val = buf[offset : offset + length]
    return tag, val, offset + length


def _iter_tlv(buf: bytes) -> List[Tuple[int, bytes]]:
    items: List[Tuple[int, bytes]] = []
    pos = 0
    while pos < len(buf):
        tag, val, pos = _read_tlv(buf, pos)
        items.append((tag, val))
    return items


def _parse_dn(seq_bytes: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for tag, rdn in _iter_tlv(seq_bytes):
        if tag != 0x31:
            continue
        for t2, atv in _iter_tlv(rdn):
            if t2 != 0x30:
                continue
            parts = _iter_tlv(atv)
            if len(parts) >= 2 and parts[0][0] == 0x06:
                label = OID_LABELS.get(parts[0][1])
                if label:
                    out[label] = parts[1][1].decode("utf-8", errors="replace")
    return out


def _parse_time(tag: int, val: bytes) -> str:
    s = val.decode("ascii", errors="replace").rstrip("Z")
    if tag == 0x17 and len(s) >= 12:  # UTCTime YYMMDDHHMMSS
        yy = int(s[:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        return f"{year:04d}-{s[2:4]}-{s[4:6]}T{s[6:8]}:{s[8:10]}:{s[10:12]}Z"
    if tag == 0x18 and len(s) >= 14:  # GeneralizedTime YYYYMMDDHHMMSS
        return f"{s[:4]}-{s[4:6]}-{s[6:8]}T{s[8:10]}:{s[10:12]}:{s[12:14]}Z"
    return s


def decode_der_cert(der: bytes) -> Dict[str, Any]:
    """Decode Subject, Issuer, Serial, Validity, SANs, and SHA-256 fingerprint from DER X.509."""
    sha256_fp = hashlib.sha256(der).hexdigest()
    _, cert_seq, _ = _read_tlv(der, 0)
    tbs_tag, tbs_bytes, _ = _read_tlv(cert_seq, 0)
    if tbs_tag != 0x30:
        return {"sha256_fingerprint": sha256_fp}

    fields = _iter_tlv(tbs_bytes)
    idx = 0
    if fields and fields[0][0] == 0xA0:
        idx = 1  # skip explicit [0] version

    serial_hex = fields[idx][1].hex() if idx < len(fields) else ""
    issuer = _parse_dn(fields[idx + 2][1]) if idx + 2 < len(fields) else {}
    validity_fields = _iter_tlv(fields[idx + 3][1]) if idx + 3 < len(fields) else []
    not_before = _parse_time(validity_fields[0][0], validity_fields[0][1]) if len(validity_fields) > 0 else ""
    not_after = _parse_time(validity_fields[1][0], validity_fields[1][1]) if len(validity_fields) > 1 else ""
    subject = _parse_dn(fields[idx + 4][1]) if idx + 4 < len(fields) else {}

    san_domains: List[str] = []
    san_ips: List[str] = []
    for tag, val in fields[idx + 6 :]:
        if tag == 0xA3:  # explicit [3] extensions
            for ext_seq_tag, ext_seq in _iter_tlv(val):
                if ext_seq_tag != 0x30:
                    continue
                for _, ext in _iter_tlv(ext_seq):
                    ext_parts = _iter_tlv(ext)
                    if ext_parts and ext_parts[0][0] == 0x06 and ext_parts[0][1] == OID_SAN:
                        # Last element is OCTET STRING containing SEQUENCE of GeneralName
                        oct_val = ext_parts[-1][1]
                        _, gn_seq, _ = _read_tlv(oct_val, 0)
                        for gn_tag, gn_val in _iter_tlv(gn_seq):
                            if gn_tag == 0x82:  # dNSName
                                san_domains.append(gn_val.decode("utf-8", errors="replace"))
                            elif gn_tag == 0x87:  # iPAddress
                                try:
                                    san_ips.append(str(ipaddress.ip_address(gn_val)))
                                except ValueError:
                                    pass

    return {
        "subject": subject,
        "issuer": issuer,
        "serial_hex": serial_hex,
        "not_before": not_before,
        "not_after": not_after,
        "san_domains": sorted(set(san_domains))[:40],
        "san_ips": sorted(set(san_ips))[:20],
        "sha256_fingerprint": sha256_fp,
    }


def fetch_tls_cert(host: str, port: int = 443, sni: str | None = None, timeout: int = 6) -> Dict[str, Any]:
    """Connect to host:port and return decoded DER certificate metadata."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=sni or host) as ssock:
            der = ssock.getpeercert(binary_form=True)
            cipher = ssock.cipher()
    if not der:
        return {}
    info = decode_der_cert(der)
    if cipher:
        info["tls_protocol"] = cipher[1]
        info["cipher_suite"] = cipher[0]
    return info
