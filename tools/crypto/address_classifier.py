"""Cryptographic blockchain address classifier & checksum validator (BTC, EVM EIP-55, TRON, TON, SOL)."""

import base64
import hashlib
import re
from typing import Any, Dict, Optional
from tools.base import BaseOSINTTool, ToolResult

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _base58_decode(s: str) -> Optional[bytes]:
    n = 0
    for ch in s:
        idx = B58_ALPHABET.find(ch)
        if idx == -1:
            return None
        n = n * 58 + idx
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def verify_base58check(addr: str) -> bool:
    raw = _base58_decode(addr)
    if not raw or len(raw) < 5:
        return False
    payload, csum = raw[:-4], raw[-4:]
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == csum


def _bech32_polymod(values: list[int]) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def verify_bech32(addr: str) -> Optional[str]:
    low = addr.lower()
    pos = low.rfind("1")
    if pos < 1 or pos + 7 > len(low):
        return None
    hrp, data_part = low[:pos], low[pos + 1 :]
    data = [BECH32_CHARSET.find(c) for c in data_part]
    if any(d == -1 for d in data):
        return None
    hrp_exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    pm = _bech32_polymod(hrp_exp + data)
    if pm == 1:
        return "bech32"
    if pm == 0x2BC830A3:
        return "bech32m"
    return None


def verify_eip55(addr: str) -> Optional[bool]:
    body = addr[2:]
    if body == body.lower() or body == body.upper():
        return None  # non-checksummed all-lower or all-upper
    try:
        from Crypto.Hash import keccak
        k = keccak.new(digest_bits=256)
        k.update(body.lower().encode("ascii"))
        h = k.hexdigest()
        expected = "".join(c.upper() if int(h[i], 16) >= 8 else c.lower() for i, c in enumerate(body))
        return body == expected
    except Exception:
        return None


def decode_ton_address(addr: str) -> Dict[str, Any]:
    padded = addr + "=" * (-len(addr) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded)
    except Exception:
        return {"checksum_valid": False}
    if len(raw) != 36:
        return {"checksum_valid": False}
    payload, crc_bytes = raw[:34], raw[34:]
    # CRC16-CCITT (XMODEM)
    crc = 0
    for b in payload:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else ((crc << 1) & 0xFFFF)
    tag = payload[0]
    wc = int.from_bytes(payload[1:2], "big", signed=True)
    return {
        "checksum_valid": crc.to_bytes(2, "big") == crc_bytes,
        "bounceable": tag in (0x11, 0x91),
        "testnet_only": bool(tag & 0x80),
        "workchain": wc,
    }


class CryptoAddressClassifier(BaseOSINTTool):
    name = "crypto_address_classifier"
    category = "crypto"
    description = "Classifies blockchain network and cryptographically validates Base58Check, Bech32/Bech32m, EIP-55 & TON CRC16."
    requires_network = False

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        addr = target.strip()
        network = "unknown"
        checksum_valid: Optional[bool] = None
        extra: Dict[str, Any] = {}

        if re.match(r"^0x[a-fA-F0-9]{40}$", addr):
            network = "EVM (Ethereum / Base / Arbitrum / Optimism / Polygon / BSC)"
            checksum_valid = verify_eip55(addr)
            extra["eip55_checksum"] = "valid" if checksum_valid is True else ("invalid" if checksum_valid is False else "not_mixed_case")
        elif re.match(r"^bc1[a-z0-9]{25,59}$", addr, re.I):
            btype = verify_bech32(addr)
            network = f"Bitcoin ({btype or 'SegWit/Taproot'})"
            checksum_valid = btype is not None
        elif re.match(r"^[13][a-zA-HJ-NP-Z0-9]{25,34}$", addr):
            network = "Bitcoin (P2PKH)" if addr.startswith("1") else "Bitcoin (P2SH)"
            checksum_valid = verify_base58check(addr)
        elif re.match(r"^T[A-Za-z1-9]{33}$", addr):
            network = "TRON (TRC20)"
            checksum_valid = verify_base58check(addr)
        elif re.match(r"^(EQ|UQ)[A-Za-z0-9_-]{46}$", addr):
            network = "TON"
            ton_meta = decode_ton_address(addr)
            checksum_valid = ton_meta.get("checksum_valid")
            extra.update(ton_meta)
        elif re.match(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$", addr):
            network = "Solana (or Base58)"

        return ToolResult(
            self.name,
            self.category,
            addr,
            "ok" if network != "unknown" else "no_data",
            data={"detected_network": network, "checksum_valid": checksum_valid, "length": len(addr), **extra},
        )
