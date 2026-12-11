"""The check digits and checksums payment details carry: base58check, bech32
and bech32m, EIP-55 (Keccak-256), TON's CRC-16, BIP-39, IBAN mod 97, Luhn,
Brazilian CPF and CNPJ, US routing numbers. SHA-256 comes from hashlib;
Keccak-256 (Ethereum's, not SHA3-256) is written out here."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256d(data: bytes) -> bytes:
    """SHA-256 applied twice, as base58check uses it."""
    return sha256(sha256(data))


_M64 = (1 << 64) - 1

_ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)  # fmt: skip

_ROTATIONS = (0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14)


def _rotl(x: int, n: int) -> int:
    n %= 64
    return ((x << n) | (x >> (64 - n))) & _M64 if n else x


def _keccak_f(state: list[int]) -> None:
    for rc in _ROUND_CONSTANTS:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        for x in range(5):
            d = c[(x + 4) % 5] ^ _rotl(c[(x + 1) % 5], 1)
            for y in range(5):
                state[x + 5 * y] ^= d
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                i = x + 5 * y
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(state[i], _ROTATIONS[i])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y] & _M64) & b[(x + 2) % 5 + 5 * y])
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Keccak-256 of ``data``, as Ethereum uses it (the original padding, not
    SHA3-256's)."""
    rate = 136
    message = bytearray(data)
    message.append(0x01)
    while len(message) % rate:
        message.append(0)
    message[-1] |= 0x80
    state = [0] * 25
    for block in range(0, len(message), rate):
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(message[block + 8 * i : block + 8 * i + 8], "little")
        _keccak_f(state)
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))


# ---------------------------------------------------------------------------
# Crypto addresses.

BITCOIN_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
RIPPLE_ALPHABET = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
_INDEX = {a: {c: i for i, c in enumerate(a)} for a in (BITCOIN_ALPHABET, RIPPLE_ALPHABET)}


@dataclass(frozen=True)
class Address:
    """A recognised address: its label, the value to report and why."""

    label: str
    value: str
    reason: str
    #: False for a form with no checksum (Solana keys, single-case EVM
    #: addresses): right in shape, not proven.
    checked: bool


def base58(text: str, alphabet: str) -> bytes | None:
    """Base58 to bytes, or ``None`` for a character outside the alphabet."""
    if len(text) > 128:
        return None
    index = _INDEX[alphabet]
    n = 0
    for c in text:
        v = index.get(c)
        if v is None:
            return None
        n = n * 58 + v
    zeros = len(text) - len(text.lstrip(alphabet[0]))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * zeros + body


def _base58check(text: str, alphabet: str) -> tuple[int, bytes] | None:
    raw = base58(text, alphabet)
    if raw is None or len(raw) != 25:
        return None
    body, check = raw[:21], raw[21:]
    if sha256d(body)[:4] != check:
        return None
    return body[0], body[1:]


_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i, g in enumerate(_GEN):
            if (top >> i) & 1:
                chk ^= g
    return chk


def _is_lower(c: str) -> bool:
    return "a" <= c <= "z"


def _is_upper(c: str) -> bool:
    return "A" <= c <= "Z"


def _ascii_lower(s: str) -> str:
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _segwit(text: str) -> tuple[str, int, int, bool] | None:
    """A SegWit address: (human-readable part, witness version, program
    length, uses bech32m)."""
    if not 14 <= len(text) <= 90:
        return None
    if any(_is_lower(c) for c in text) and any(_is_upper(c) for c in text):
        return None
    lower = _ascii_lower(text)
    split = lower.rfind("1")
    if split < 0:
        return None
    hrp, rest = lower[:split], lower[split + 1 :]
    if not hrp or len(rest) < 6:
        return None
    data = []
    for c in rest:
        p = _CHARSET.find(c)
        if p < 0:
            return None
        data.append(p)
    hb = hrp.encode("utf-8")
    values = [b >> 5 for b in hb] + [0] + [b & 31 for b in hb] + data
    check = _polymod(values)
    if check == 1:
        m = False
    elif check == 0x2BC830A3:
        m = True
    else:
        return None
    payload = data[:-6]
    if not payload:
        return None
    version, program5 = payload[0], payload[1:]
    acc = 0
    bits = 0
    program = []
    for v in program5:
        acc = ((acc << 5) | v) & 0xFFFFFFFF
        bits += 5
        if bits >= 8:
            bits -= 8
            program.append((acc >> bits) & 0xFF)
    if bits >= 5 or (acc & ((1 << bits) - 1)) != 0:
        return None
    if version == 0:
        ok = not m and len(program) in (20, 32)
    elif 1 <= version <= 16:
        ok = m and 2 <= len(program) <= 40
    else:
        ok = False
    return (hrp, version, len(program), m) if ok else None


def _eip55(hex40: str) -> str:
    lower = _ascii_lower(hex40)
    digest = keccak256(lower.encode("ascii"))
    out = []
    for i, c in enumerate(lower):
        nibble = (digest[i // 2] >> (4 if i % 2 == 0 else 0)) & 0x0F
        out.append(c.upper() if _is_lower(c) and nibble >= 8 else c)
    return "".join(out)


def _crc16_xmodem(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def _base64_value(c: str) -> int | None:
    if "A" <= c <= "Z":
        return ord(c) - 65
    if "a" <= c <= "z":
        return ord(c) - 97 + 26
    if "0" <= c <= "9":
        return ord(c) - 48 + 52
    if c in "+-":
        return 62
    if c in "/_":
        return 63
    return None


def _ton_friendly(text: str) -> bool:
    """A TON address in its 48-character user-friendly form."""
    if len(text) != 48:
        return False
    raw = bytearray()
    for k in range(0, 48, 4):
        n = 0
        for c in text[k : k + 4]:
            v = _base64_value(c)
            if v is None:
                return False
            n = (n << 6) | v
        raw.extend(n.to_bytes(4, "big")[1:])
    tag_ok = raw[0] in (0x11, 0x51, 0x91, 0xD1)
    workchain_ok = raw[1] in (0x00, 0xFF)
    return tag_ok and workchain_ok and _crc16_xmodem(bytes(raw[:34])).to_bytes(2, "big") == bytes(raw[34:36])


_HEX = frozenset("0123456789abcdefABCDEF")


def recognise_address(text: str) -> Address | None:
    """The address ``text`` is, if any: one candidate string, no spaces,
    already joined from its pieces (ASCII)."""
    n = len(text)
    # EVM: 0x and 40 hexadecimal digits.
    if n == 42 and (text.startswith("0x") or text.startswith("0X")):
        hex40 = text[2:]
        if not all(c in _HEX for c in hex40):
            return None
        canonical = _eip55(hex40)
        mixed = any(_is_lower(c) for c in hex40) and any(_is_upper(c) for c in hex40)
        if mixed:
            if canonical == hex40:
                return Address("payment_evm", "0x" + canonical, "eip55_checksum", True)
            return None
        return Address("payment_evm", "0x" + canonical, "evm_hex", False)
    # TON raw form: workchain, colon, 64 hexadecimal digits.
    for prefix in ("0:", "-1:"):
        if text.startswith(prefix):
            hex64 = text[len(prefix) :]
            if len(hex64) == 64 and all(c in _HEX for c in hex64):
                return Address("payment_ton", _ascii_lower(text), "ton_raw", True)
            return None
    if _ton_friendly(text):
        return Address("payment_ton", text, "ton_crc16", True)
    lower = _ascii_lower(text)
    if lower.startswith("bc1") or lower.startswith("ltc1"):
        found = _segwit(text)
        if found is None:
            return None
        hrp, _, _, m = found
        label = "payment_btc" if hrp == "bc" else "payment_ltc"
        return Address(label, lower, "bech32m_checksum" if m else "bech32_checksum", True)
    if not 25 <= n <= 44:
        return None
    if text.startswith("r"):
        found58 = _base58check(text, RIPPLE_ALPHABET)
        if found58 is not None and found58[0] == 0:
            return Address("payment_xrp", text, "base58check", True)
    found58 = _base58check(text, BITCOIN_ALPHABET)
    if found58 is not None:
        version = found58[0]
        if version in (0x00, 0x05):
            label = "payment_btc"
        elif version in (0x30, 0x32):
            label = "payment_ltc"
        elif version in (0x1E, 0x16):
            label = "payment_doge"
        elif version == 0x41:
            label = "payment_tron"
        else:
            return None
        return Address(label, text, "base58check", True)
    # Solana: a base58 public key of 32 bytes, with letters of both cases.
    if n >= 32:
        mixed = any(_is_lower(c) for c in text) and any(_is_upper(c) for c in text)
        if mixed:
            raw = base58(text, BITCOIN_ALPHABET)
            if raw is not None and len(raw) == 32:
                return Address("payment_sol", text, "solana_key", False)
    return None


# ---------------------------------------------------------------------------
# Bank and card numbers.


def iban(text: str, length_of: Callable[[str], int | None]) -> bool:
    """Is ``text`` (upper case, no spaces) an IBAN whose length fits its
    country and whose check digits hold?"""
    n = len(text)
    if n < 15 or n > 34:
        return False
    if not (_is_upper(text[0]) and _is_upper(text[1]) and text[2].isdigit() and text[3].isdigit()):
        return False
    if not all(_is_upper(c) or "0" <= c <= "9" for c in text[4:]):
        return False
    if length_of(text[:2]) != n:
        return False
    remainder = 0
    for c in text[4:] + text[:4]:
        value = ord(c) - 48 if "0" <= c <= "9" else ord(c) - 65 + 10
        remainder = (remainder * 100 + value) % 97 if value >= 10 else (remainder * 10 + value) % 97
    return remainder == 1


def luhn(digits: str) -> bool:
    """The Luhn check over a string of ASCII digits."""
    total = 0
    for i, c in enumerate(reversed(digits)):
        d = ord(c) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def network(digits: str) -> str | None:
    """The card network for a number of this prefix and length."""
    n = len(digits)

    def prefix(k: int) -> int:
        return int(digits[:k]) if n >= k else 0

    p1, p2, p3, p4, p6 = prefix(1), prefix(2), prefix(3), prefix(4), prefix(6)
    if 2200 <= p4 <= 2204 and n == 16:
        return "mir"
    if p1 == 4 and n in (16, 19):
        return "visa"
    if (51 <= p2 <= 55 or 2221 <= p4 <= 2720) and n == 16:
        return "mastercard"
    if p2 in (34, 37) and n == 15:
        return "amex"
    if (p4 == 6011 or 644 <= p3 <= 649 or p2 == 65 or 622126 <= p6 <= 622925) and 16 <= n <= 19:
        return "discover"
    if p2 == 62 and 16 <= n <= 19:
        return "unionpay"
    if 3528 <= p4 <= 3589 and 16 <= n <= 19:
        return "jcb"
    if (p2 == 36 or 300 <= p3 <= 305 or p2 in (38, 39)) and 14 <= n <= 16:
        return "diners"
    if (p2 == 50 or 56 <= p2 <= 58 or p2 in (63, 67)) and 16 <= n <= 19:
        return "maestro"
    return None


def cpf(digits: str) -> bool:
    """A Brazilian CPF (11 digits) whose two check digits hold."""
    d = [ord(c) - 48 for c in digits]
    if len(d) != 11 or all(x == d[0] for x in d):
        return False

    def check(n: int) -> int:
        r = sum(d[i] * (n + 1 - i) for i in range(n)) * 10 % 11
        return 0 if r == 10 else r

    return check(9) == d[9] and check(10) == d[10]


def cnpj(digits: str) -> bool:
    """A Brazilian CNPJ (14 digits) whose two check digits hold."""
    d = [ord(c) - 48 for c in digits]
    if len(d) != 14 or all(x == d[0] for x in d):
        return False

    def check(n: int) -> int:
        weights = [(2, 3, 4, 5, 6, 7, 8, 9)[(n - 1 - i) % 8] for i in range(n)]
        r = sum(d[i] * weights[i] for i in range(n)) % 11
        return 0 if r < 2 else 11 - r

    return check(12) == d[12] and check(13) == d[13]


def aba(digits: str) -> bool:
    """A US routing number (9 digits) whose ABA checksum holds."""
    d = [ord(c) - 48 for c in digits]
    if len(d) != 9 or all(x == 0 for x in d):
        return False
    total = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])
    return total % 10 == 0


# ---------------------------------------------------------------------------
# Recovery phrases.


@dataclass(frozen=True)
class Run:
    """A run of list words: byte range in the text, and how many words."""

    start: int
    end: int
    words: int
    #: A run of 12, 15, 18, 21 or 24 words whose BIP-39 checksum holds.
    checksum: bool


def bip39_checksum(indices: list[int]) -> bool:
    """Does this phrase of list words carry a valid BIP-39 checksum?"""
    n = len(indices)
    if n not in (12, 15, 18, 21, 24):
        return False
    total_bits = n * 11
    check_bits = total_bits // 33
    entropy_bits = total_bits - check_bits
    value = 0
    for i in indices:
        value = (value << 11) | i
    entropy = value >> check_bits
    check = value & ((1 << check_bits) - 1)
    digest = sha256(entropy.to_bytes(entropy_bits // 8, "big"))
    return digest[0] >> (8 - check_bits) == check


_LOWER = frozenset(b"abcdefghijklmnopqrstuvwxyz")
_ALPHA = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_DIGIT = frozenset(b"0123456789")
_ALNUM = _ALPHA | _DIGIT
_SKIP = frozenset(b" \t\n\x0c\r,;-")


def seed_runs(text: bytes, index: dict[bytes, int]) -> list[Run]:
    """Runs of twelve or more list words in ``text`` (lower case UTF-8
    bytes). Words may be separated by spaces, commas, new lines or numbering
    ("1. abandon 2. ability")."""
    out: list[Run] = []
    current: list[tuple[int, int, int]] = []

    def flush() -> None:
        if len(current) >= 12:
            indices = [w[2] for w in current]
            valid = None
            for n in (24, 21, 18, 15, 12):
                if n > len(indices):
                    continue
                for s in range(len(indices) - n + 1):
                    if bip39_checksum(indices[s : s + n]):
                        valid = (s, n)
                        break
                if valid:
                    break
            if valid:
                s, n = valid
                out.append(Run(current[s][0], current[s + n - 1][1], n, True))
            else:
                out.append(Run(current[0][0], current[-1][1], len(current), False))
        current.clear()

    size = len(text)
    i = 0
    while i < size:
        b = text[i]
        if b in _LOWER:
            start = i
            while i < size and text[i] in _ALPHA:
                i += 1
            glued = i < size and (text[i] in _DIGIT or text[i] >= 0x80)
            glued_before = start > 0 and (text[start - 1] in _ALNUM or text[start - 1] >= 0x80)
            found = index.get(text[start:i]) if not glued and not glued_before else None
            if found is not None:
                current.append((start, i, found))
            else:
                flush()
        elif b in _SKIP:
            i += 1
        elif b in _DIGIT:
            start = i
            while i < size and text[i] in _DIGIT:
                i += 1
            if i - start > 2 or not (i < size and text[i] in b".):\x20"):
                flush()
            elif text[i] != 0x20:
                i += 1
        else:
            flush()
            i += 1
    flush()
    return out
