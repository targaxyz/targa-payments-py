"""Find payment details in messages and profiles: crypto addresses checked by
their checksums, pasted recovery phrases, payment handles and links,
gift-card requests, IBANs, card numbers and requests for bank details.

Findings have ``kind`` ``Kind.CONTACT``, as contacts do: like a phone number,
a wallet or a payment handle is a way to take a deal off the platform. Labels
start with ``payment_``. Card numbers are masked in ``value``, and a recovery
phrase is never echoed.

A port of the Rust crate targa-payments: the same data file and the same
findings for the same text.
"""

from __future__ import annotations

import json
from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files

from targa_finding import Confidence, Finding, Kind, Reason, Span
from targa_unmask import Options as UnmaskOptions
from targa_unmask import unmask, unmask_mapped

from . import _checks, _data

__all__ = [
    "Confidence",
    "Finding",
    "Kind",
    "MAX_TEXT",
    "Options",
    "Reason",
    "Span",
    "UNICODE_VERSION",
    "find",
    "find_with",
    "labels",
    "reasons",
]

__version__ = "0.1.0"

#: The longest text read, in UTF-8 bytes; the rest is not checked.
MAX_TEXT = 32 * 1024

_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}


@dataclass(frozen=True)
class Options:
    """What to report: ``min_confidence`` leaves out findings below it
    (``LOW`` by default); ``labels`` reports only these (empty, the default,
    reports all)."""

    min_confidence: Confidence = Confidence.LOW
    labels: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.min_confidence, Confidence):
            object.__setattr__(self, "min_confidence", Confidence(self.min_confidence))
        if isinstance(self.labels, str):
            object.__setattr__(self, "labels", (self.labels,))
        elif not isinstance(self.labels, tuple):
            object.__setattr__(self, "labels", tuple(self.labels))


def labels() -> tuple[str, ...]:
    """Every label a finding can carry."""
    return _data.LABELS


_REASONS: tuple[tuple[str, str], ...] = (
    ("base58check", "A base58check address whose checksum holds."),
    ("bech32_checksum", "A SegWit address whose bech32 checksum holds."),
    ("bech32m_checksum", "A Taproot or later SegWit address whose bech32m checksum holds."),
    ("eip55_checksum", "An EVM address whose mixed-case EIP-55 checksum holds."),
    (
        "evm_hex",
        "0x and 40 hexadecimal digits in one case: an EVM address, which carries no checksum in this form.",
    ),
    ("ton_crc16", "A TON address whose CRC-16 checksum holds."),
    ("ton_raw", "A TON address in raw form: a workchain and 64 hexadecimal digits."),
    (
        "solana_key",
        "A base58 string that decodes to a 32-byte key, as Solana addresses do. It carries no checksum.",
    ),
    ("chain_named", "The chain or wallet is named next to it."),
    (
        "bip39_checksum",
        "Words of the BIP-39 list whose checksum holds: a recovery phrase that would open a wallet.",
    ),
    ("bip39_words", "Twelve or more words of the BIP-39 list next to words about a wallet or a phrase."),
    ("seed_request", "Asks to type, send or confirm a recovery phrase or private key."),
    ("payment_link", "A link of the payment app's own form."),
    ("app_named", "The payment app is named next to it."),
    ("upi_handle", "A UPI payment address: a name and a known UPI handle."),
    (
        "pix_key",
        "A Pix key next to the word Pix or chave: a CPF, a CNPJ, a phone number, an email or a random key.",
    ),
    ("valid_cpf", "The key is a CPF whose check digits hold."),
    ("valid_cnpj", "The key is a CNPJ whose check digits hold."),
    ("gift_card_request", "Names a gift-card brand and asks for its codes."),
    ("iban_checksum", "An IBAN of the right length for its country whose mod-97 check holds."),
    ("luhn_valid", "A card number of a known network and length whose Luhn check digit holds."),
    ("card_named", "A word about cards stands next to the number."),
    (
        "bank_detail_request",
        "Asks for bank or card details: an account number, a routing code, a card number.",
    ),
    ("routing_checksum", "A US routing number whose ABA checksum holds stands next to the request."),
    (
        "secret_requested",
        "Asks for a secret that pays out: a CVV, a PIN, an online banking login, a one-time code.",
    ),
    ("disguised", "Written to get past a filter: spaced, split, full-width or with invisible characters."),
)
_DETAIL = dict(_REASONS)


def reasons() -> tuple[tuple[str, str], ...]:
    """The reason codes a finding can carry, each with its sentence."""
    return _REASONS


# ---------------------------------------------------------------------------
# Unicode, as the Rust standard library reads it.


@lru_cache(maxsize=1)
def _unicode() -> tuple[list[int], list[int], dict[int, int], str]:
    data = json.loads(files("targa_payments").joinpath("_unicode.json").read_text(encoding="utf-8"))
    starts = [a for a, _ in data["alphanumeric"]]
    ends = [b for _, b in data["alphanumeric"]]
    lower = {a: b for a, b in data["lower_same_len"]}
    return starts, ends, lower, data["unicode_version"]


#: The version of the Unicode data used to read text (that of the Rust
#: crate's compiler, bundled so that every Python version agrees).
UNICODE_VERSION = _unicode()[3]


def _is_alphanumeric(c: str) -> bool:
    cp = ord(c)
    if cp < 0x80:
        return c.isalnum()
    starts, ends, _, _ = _unicode()
    i = bisect_right(starts, cp) - 1
    return i >= 0 and cp <= ends[i]


_WHITE_SPACE = frozenset(
    "\t\n\x0b\x0c\r \x85\xa0        "
    "        　"
)


def _lower_same_len(text: str) -> str:
    """Lower case that keeps every byte offset: a character whose lower case
    has another length stays as it is."""
    return text.translate(_unicode()[2])


def _is_han(c: str) -> bool:
    cp = ord(c)
    return 0x3400 <= cp <= 0x4DBF or 0x4E00 <= cp <= 0x9FFF or 0xF900 <= cp <= 0xFAFF or 0x20000 <= cp <= 0x2FFFF


def _is_word_char(c: str | None) -> bool:
    return c is not None and _is_alphanumeric(c) and not _is_han(c)


def _unmask_options() -> UnmaskOptions:
    return UnmaskOptions(lower=False)


def _normalize(word: str) -> str:
    return _lower_same_len(unmask(word, _unmask_options()))


@lru_cache(maxsize=1)
def _rules() -> _data.Data:
    return _data.load(_data.bundled_text(), _normalize)


# ---------------------------------------------------------------------------
# Byte strings: the scan reads UTF-8 bytes, as the Rust crate does, so every
# window and limit counts the same bytes.


def _cont(b: int) -> bool:
    return 0x80 <= b <= 0xBF


def _floor(data: bytes, at: int) -> int:
    at = min(at, len(data))
    while at < len(data) and _cont(data[at]):
        at -= 1
    return at


def _ceil(data: bytes, at: int) -> int:
    at = min(at, len(data))
    while at < len(data) and _cont(data[at]):
        at += 1
    return at


def _char_before(data: bytes, at: int) -> str | None:
    if at <= 0:
        return None
    s = at - 1
    while s > 0 and _cont(data[s]):
        s -= 1
    return data[s:at].decode("utf-8", "surrogatepass")


def _char_after(data: bytes, at: int) -> str | None:
    if at >= len(data):
        return None
    e = at + 1
    while e < len(data) and _cont(data[e]):
        e += 1
    return data[at:e].decode("utf-8", "surrogatepass")


def _first_char(word: bytes) -> str:
    return _char_after(word, 0) or " "


def _last_char(word: bytes) -> str:
    return _char_before(word, len(word)) or " "


_OCC_CACHE: dict[bytes, tuple[bytes, bool, bool]] = {}


def _occurrences(low: bytes, word: bytes) -> list[tuple[int, int]]:
    """Where ``word`` stands in ``low`` as a whole word (substring for
    Chinese)."""
    out: list[tuple[int, int]] = []
    at = low.find(word)
    if at < 0:
        return out
    first_word = _is_word_char(_first_char(word))
    last_word = _is_word_char(_last_char(word))
    size = len(word)
    while at >= 0:
        end = at + size
        left_ok = not first_word or not _is_word_char(_char_before(low, at))
        right_ok = not last_word or not _is_word_char(_char_after(low, end))
        if left_ok and right_ok:
            out.append((at, end))
        at = low.find(word, end)
    return out


def _all_occurrences(low: bytes, words: Iterable[bytes]) -> list[tuple[int, int]]:
    out: set[tuple[int, int]] = set()
    for w in words:
        out.update(_occurrences(low, w))
    return sorted(out)


def _near(spans: list[tuple[int, int]], frm: int, to: int) -> bool:
    return any(e > frm and s < to for s, e in spans)


_SENTENCE_ENDS = frozenset("\n!?。！？")


def _sentence_start(low: bytes, at: int) -> int:
    """The start of the sentence that holds ``at`` (looking back at most 400
    bytes)."""
    at = _floor(low, at)
    limit = _floor(low, max(at - 400, 0))
    segment = low[limit:at].decode("utf-8", "surrogatepass")
    i = at
    next_is_space = True
    for c in reversed(segment):
        i -= len(c.encode("utf-8", "surrogatepass"))
        if c in _SENTENCE_ENDS or (c == "." and next_is_space):
            return i + len(c.encode("utf-8", "surrogatepass"))
        next_is_space = c in _WHITE_SPACE
    return limit


class _Hit:
    """One finding before it becomes a Finding: byte range in the unmasked
    text."""

    __slots__ = ("label", "value", "start", "end", "confidence", "reasons")

    def __init__(self, label: str, value: str, start: int, end: int, confidence: Confidence, reasons: list[str]):
        self.label = label
        self.value = value
        self.start = start
        self.end = end
        self.confidence = confidence
        self.reasons = reasons


class _Reading:
    """The text being read: unmasked, as UTF-8 bytes, and a lower-case copy
    with the same byte offsets."""

    __slots__ = ("unmasked", "text", "low")

    def __init__(self, unmasked) -> None:
        self.unmasked = unmasked
        self.text: bytes = unmasked.text.encode("utf-8", "surrogatepass")
        self.low: bytes = _lower_same_len(unmasked.text).encode("utf-8", "surrogatepass")


def _words(words: Iterable[str]) -> list[bytes]:
    return [w.encode("utf-8", "surrogatepass") for w in words]


@lru_cache(maxsize=1)
def _encoded() -> dict[str, list[bytes]]:
    """The word lists of the data file as UTF-8 bytes."""
    d = _rules()
    return {
        name: _words(getattr(d, name))
        for name in (
            "wechat_payment_words",
            "card_words",
            "code_words",
            "gift_asks",
            "seed_words",
            "seed_context",
            "seed_asks",
            "bank_details",
            "bank_asks",
            "negations",
            "card_context",
            "solana_context",
        )
    }


# ---------------------------------------------------------------------------
# Addresses, IBANs and card numbers: runs of letters and digits, joined across
# single spaces and dashes when the parts only make sense together.

_ALNUM = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
_ALPHA = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_DIGITS = frozenset(b"0123456789")
_HEX = frozenset(b"0123456789abcdefABCDEF")
_WORDB = _ALNUM | {ord("_")}


def _chunks(text: bytes) -> list[tuple[int, int]]:
    out = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] in _WORDB:
            start = i
            while i < n and text[i] in _WORDB:
                i += 1
            # TON's raw form keeps its colon: "0:" or "-1:".
            if i < n and text[i] == 0x3A and text[start:i] in (b"0", b"1"):
                tail = i + 1
                j = tail
                while j < n and text[j] in _HEX:
                    j += 1
                if j - tail == 64:
                    s = start - 1 if start > 0 and text[start - 1] == 0x2D else start
                    out.append((s, j))
                    i = j
                    continue
            out.append((start, i))
        else:
            i += 1
    return out


def _pieces(text: bytes, parts: list[tuple[int, int]]) -> bool:
    """Do these chunks look like one value cut into pieces?"""
    if all(all(b in _DIGITS for b in text[s:e]) for s, e in parts):
        return True
    lens = [parts[0][1] - parts[0][0]]
    for (a0, a1), (b0, b1) in zip(parts, parts[1:]):
        gap = text[a1:b0]
        size = len(gap) + b1 - b0
        if gap == b" ":
            lens.append(size - 1)
        else:
            lens[-1] += size
    if len(lens) == 1:
        return True
    last, rest = lens[-1], lens[:-1]
    even = all(x == rest[0] for x in rest) and last <= rest[0]
    halves = len(lens) == 2 and abs(lens[0] - lens[1]) <= 1
    return even or halves


def _recognise(candidate: str, joined: bool, data: _data.Data) -> tuple[str, str, Confidence, list[str]] | None:
    """Is this a card number, an IBAN or an address?"""
    if candidate.isdigit() and candidate.isascii():
        if 14 <= len(candidate) <= 19 and _checks.luhn(candidate) and _checks.network(candidate) is not None:
            return ("payment_card", f"**** {candidate[-4:]}", Confidence.MEDIUM, ["luhn_valid"])
        return None
    upper = candidate.upper()
    iban_shaped = len(upper) >= 15 and upper[0].isalpha() and "0" <= upper[2] <= "9"
    if iban_shaped and _checks.iban(upper, data.iban_lengths.get):
        return ("payment_iban", upper, Confidence.HIGH, ["iban_checksum"])
    address = _checks.recognise_address(candidate)
    if address is None:
        return None
    if joined and address.label == "payment_sol" and not any("0" <= c <= "9" for c in candidate):
        # Joined pieces with no checksum to prove them: only a key with
        # digits in it.
        return None
    confidence = Confidence.HIGH if address.checked else Confidence.MEDIUM
    return (address.label, address.value, confidence, [address.reason])


def _scan_chunks(reading: _Reading, data: _data.Data, hits: list[_Hit]) -> None:
    text = reading.text
    chunks = _chunks(text)
    i = 0
    while i < len(chunks):
        best = None
        plain = ""
        dashed = ""
        has_dash = False
        for j in range(i, min(len(chunks), i + 14)):
            if j > i:
                gap = text[chunks[j - 1][1] : chunks[j][0]]
                if gap not in (b"", b" ", b"-"):
                    break
                if gap == b"-":
                    dashed += "-"
                    has_dash = True
            piece = text[chunks[j][0] : chunks[j][1]].decode("ascii")
            plain += piece
            dashed += piece
            if len(plain) > 100:
                break
            if len(plain) < 12:
                continue
            joined = j > i
            if joined and not _pieces(text, chunks[i : j + 1]):
                continue
            found = _recognise(plain, joined, data)
            if found is None and has_dash:
                found = _recognise(dashed, joined, data)
            if found is not None:
                best = (j, found)
        if best is None:
            i += 1
            continue
        j, (label, value, confidence, reasons) = best
        start, end = chunks[i][0], chunks[j][1]
        # A word about cards or the chain next to it lifts it.
        low = reading.low
        frm = _floor(low, max(start - 60, 0))
        to = _ceil(low, end + 60)
        context = None
        if label == "payment_card":
            context = (_encoded()["card_context"], "card_named")
        elif label == "payment_sol":
            context = (_encoded()["solana_context"], "chain_named")
        if context is not None and _near(_all_occurrences(low[frm:to], context[0]), 0, to - frm):
            confidence = Confidence.HIGH
            reasons.append(context[1])
        # Cards and IBANs are printed in groups; an address is not.
        if j > i and label not in ("payment_card", "payment_iban"):
            reasons.append("disguised")
        hits.append(_Hit(label, value, start, end, confidence, reasons))
        i = j + 1


# ---------------------------------------------------------------------------
# Payment apps: links, and handles named next to the app.

_LOCAL = _ALNUM | frozenset(b"._%+-")


def _email_at(text: bytes, at_sign: int) -> tuple[int, int] | None:
    s = at_sign
    while s > 0 and text[s - 1] in _LOCAL:
        s -= 1
    e = at_sign + 1
    n = len(text)
    while e < n and (text[e] in _ALNUM or text[e] in b"-."):
        e += 1
    while e > at_sign + 1 and text[e - 1] == 0x2E:
        e -= 1
    domain = text[at_sign + 1 : e]
    tld = domain.rsplit(b".", 1)[-1]
    if s < at_sign and b"." in domain and len(tld) >= 2 and all(b in _ALPHA for b in tld):
        return s, e
    return None


def _digit_runs(text: bytes, frm: int, to: int, separators: bytes) -> list[tuple[int, int, str]]:
    """Runs of digits with separators in ``text[frm:to]``: (start, end,
    digits)."""
    out = []
    n = len(text)
    i = frm
    while i < to:
        b = text[i]
        if b in _DIGITS or (b == 0x2B and i + 1 < n and text[i + 1] in _DIGITS):
            start = i
            digits: list[str] = []
            end = i
            while i < n and (text[i] in _DIGITS or text[i] == 0x2B or text[i] in separators):
                if text[i] in _DIGITS:
                    digits.append(chr(text[i]))
                    end = i + 1
                elif text[i] == 0x2B and i != start:
                    break
                i += 1
                if len(digits) > 20:
                    break
            # Glued to letters: a code, not a number.
            glued = (end < n and text[end] in _ALPHA) or (start > 0 and text[start - 1] in _ALPHA)
            if not glued:
                out.append((start, end, "".join(digits)))
            i = max(i, end)
        else:
            i += 1
    return out


_HANDLE = _ALNUM | frozenset(b"_-.")


def _handle_after(text: bytes, frm: int, to: int, sigil: int) -> tuple[int, int] | None:
    n = len(text)
    i = frm
    while i < to:
        if text[i] == sigil and not (i > 0 and text[i - 1] in _ALNUM):
            start = i + 1
            e = start
            while e < n and text[e] in _HANDLE:
                e += 1
            while e > start and text[e - 1] in b".-":
                e -= 1
            handle = text[start:e]
            letter_first = bool(handle) and handle[0] in _ALPHA
            is_email = e < n and text[e] == 0x40
            if 2 <= len(handle) <= 32 and (sigil == 0x40 or letter_first) and not is_email:
                return i, e
        i += 1
    return None


_WECHAT_STOP = frozenset(["wechat", "weixin", "pay", "payment", "transfer", "number", "account", "please", "thanks"])
_WECHAT_ID = _ALNUM | frozenset(b"_-")


def _wechat_id_after(text: bytes, frm: int, to: int) -> tuple[int, int] | None:
    n = len(text)
    i = frm
    while i < to:
        if text[i] in _ALPHA and not (i > 0 and (text[i - 1] in _ALNUM or text[i - 1] == 0x5F)):
            s = i
            while i < n and text[i] in _WECHAT_ID:
                i += 1
            ident = text[s:i].decode("ascii")
            # IDs people share hold a digit, "_" or "-"; plain words do not.
            marked = any(c.isdigit() or c in "_-" for c in ident)
            if (
                6 <= len(ident) <= 20
                and marked
                and ident.lower() not in _WECHAT_STOP
                and not (i < n and text[i] == 0x40)
            ):
                return s, i
        else:
            i += 1
    return None


def _pix_key(digits: str) -> str | None:
    n = len(digits)
    if n == 11 and _checks.cpf(digits):
        return "valid_cpf"
    # A phone number: area code, then a mobile number starting with 9.
    if n == 11 and digits[2] == "9" and digits[0] != "0":
        return "pix_key"
    if n == 13 and digits.startswith("55") and digits[4] == "9":
        return "pix_key"
    if n == 14 and _checks.cnpj(digits):
        return "valid_cnpj"
    return None


def _uuid_at(text: bytes, frm: int, to: int) -> tuple[int, int] | None:
    n = len(text)
    i = frm
    while i + 36 <= n and i < to:
        cand = text[i : i + 36]
        shape = all((b == 0x2D) if k in (8, 13, 18, 23) else (b in _HEX) for k, b in enumerate(cand))
        bounded = (i == 0 or text[i - 1] not in _ALNUM) and (i + 36 >= n or text[i + 36] not in _ALNUM)
        if shape and bounded:
            return i, i + 36
        i += 1
    return None


def _ascii(data: bytes) -> str:
    return data.decode("utf-8", "surrogatepass")


def _ascii_lower(data: bytes) -> str:
    return _ascii(data.lower())


def _take_handle(text: bytes, frm: int, to: int, take: str) -> tuple[int, int, str, str] | None:
    """The handle an app takes, in ``text[frm:to]``: (start, end, value,
    reason)."""
    if take == "email":
        at = text.find(b"@", frm, to)
        if at < 0:
            return None
        found = _email_at(text, at)
        if found is None:
            return None
        s, e = found
        return s, e, _ascii_lower(text[s:e]), "app_named"
    if take in ("us_phone", "cn_phone", "ru_phone"):
        for s, e, digits in _digit_runs(text, frm, to, b" -()."):
            n = len(digits)
            value = None
            if take == "us_phone":
                if n == 10:
                    value = digits
                elif n == 11 and digits.startswith("1"):
                    value = digits[1:]
            elif take == "cn_phone":
                if n == 11 and digits.startswith("1"):
                    value = digits
                elif n == 13 and digits.startswith("861"):
                    value = digits[2:]
            else:
                if n == 11 and (digits.startswith("7") or digits.startswith("8")):
                    value = "7" + digits[1:]
                elif n == 10 and digits.startswith("9"):
                    value = "7" + digits
            if value is not None:
                return s, e, value, "app_named"
        return None
    if take in ("at_handle", "cashtag"):
        found = _handle_after(text, frm, to, 0x40 if take == "at_handle" else 0x24)
        if found is None:
            return None
        s, e = found
        return s, e, _ascii_lower(text[s + 1 : e]), "app_named"
    if take == "wechat_id":
        found = _wechat_id_after(text, frm, to)
        if found is None:
            return None
        s, e = found
        return s, e, _ascii(text[s:e]), "app_named"
    if take == "pix_key":
        found = _uuid_at(text, frm, to)
        if found is not None:
            s, e = found
            return s, e, _ascii_lower(text[s:e]), "pix_key"
        for s, e, digits in _digit_runs(text, frm, to, b" -()./"):
            reason = _pix_key(digits)
            if reason is not None:
                return s, e, digits, reason
        return None
    if take == "yoomoney_wallet":
        for s, e, digits in _digit_runs(text, frm, to, b" -"):
            if digits.startswith("4100") and 14 <= len(digits) <= 16:
                return s, e, digits, "app_named"
        return None
    # Found without a name: UPI addresses by their handle, links by their
    # prefix.
    return None


_PAY_NAMES = frozenset(["wechat pay", "wechatpay", "weixin pay", "微信支付", "微信转账", "微信收款", "微信付款"])
_LINK_ID = _ALNUM | frozenset(b"_-.@$")
_UPI_LOCAL = _ALNUM | frozenset(b"._-")


@lru_cache(maxsize=1)
def _apps() -> list[tuple[str, list[bytes], list[tuple[str, bytes]], tuple[str, ...]]]:
    return [
        (app.label, _words(app.links), [(n, n.encode("utf-8")) for n in app.names], app.takes)
        for app in _rules().apps
    ]


def _scan_apps(reading: _Reading, data: _data.Data, hits: list[_Hit]) -> None:
    text = reading.text
    low = reading.low
    n = len(text)
    found: list[tuple[_Hit, int]] = []  # hit, distance from the app's name
    wechat_payments = _all_occurrences(low, _encoded()["wechat_payment_words"])
    for label, links, names, takes in _apps():
        # Links: the id after the app's own prefix.
        for prefix in links:
            at = low.find(prefix)
            while at >= 0:
                nxt = at + len(prefix)
                # "evilpaypal.me/" is not PayPal's link.
                glued = at > 0 and (low[at - 1] in _ALNUM or low[at - 1] == 0x2E)
                if not glued or low[:at].endswith(b"www."):
                    s = at + len(prefix)
                    e = s
                    while e < n and text[e] in _LINK_ID:
                        e += 1
                    while e > s and text[e - 1] in b".-":
                        e -= 1
                    if e - s >= 2:
                        ident = _ascii(text[s:e]).lstrip("$").lower()
                        if any(c.isascii() and c.isalnum() for c in ident):
                            found.append((_Hit(label, ident, at, e, Confidence.HIGH, ["payment_link"]), 0))
                at = low.find(prefix, nxt)
        # Handles named next to the app.
        generic_wechat = label == "payment_wechat_pay"
        for name, encoded in names:
            pay_name = name in _PAY_NAMES
            for s, e in _occurrences(low, encoded):
                # "WeChat" alone is a messenger: it is a way to pay only with
                # a word about paying next to it.
                if generic_wechat and not pay_name and not _near(wechat_payments, max(s - 40, 0), e + 60):
                    continue
                reach = 30 if generic_wechat else 60
                to = _ceil(text, e + reach)
                for take in takes:
                    got = _take_handle(text, e, to, take)
                    if got is not None:
                        hs, he, value, reason = got
                        found.append((_Hit(label, value, hs, he, Confidence.HIGH, [reason, "app_named"]), hs - e))
    # UPI addresses: a name and a known handle, no app name needed.
    at = text.find(b"@")
    while at >= 0:
        s = at
        while s > 0 and text[s - 1] in _UPI_LOCAL:
            s -= 1
        e = at + 1
        while e < n and text[e] in _ALPHA:
            e += 1
        handle = _ascii(low[at + 1 : e])
        continues = (e < n and text[e] == 0x2E and e + 1 < n and text[e + 1] in _ALNUM) or (
            e < n and text[e] in _DIGITS
        )
        if s + 2 <= at and not continues and handle in data.upi_handles:
            found.append((_Hit("payment_upi", _ascii(low[s:e]), s, e, Confidence.HIGH, ["upi_handle"]), 0))
        at = text.find(b"@", at + 1)
    # Nearest name first; one finding per place.
    found.sort(key=lambda hd: (hd[1], hd[0].start))
    for hit, _ in found:
        hit.reasons = [r for k, r in enumerate(hit.reasons) if k == 0 or hit.reasons[k - 1] != r]
        if not any(h.start < hit.end and hit.start < h.end for h in hits):
            hits.append(hit)


# ---------------------------------------------------------------------------
# Requests: recovery phrases, gift cards, bank details.


def _negated(low: bytes, at: int) -> bool:
    start = _sentence_start(low, at)
    return bool(_all_occurrences(low[start:at], _encoded()["negations"]))


def _scan_seeds(reading: _Reading, data: _data.Data, hits: list[_Hit]) -> None:
    low = reading.low
    words = _encoded()
    strong = _all_occurrences(low, words["seed_words"])
    weak = _all_occurrences(low, words["seed_context"])
    any_run = False
    for run in _checks.seed_runs(low, _data.bip39_index()):
        frm = _floor(low, max(run.start - 120, 0))
        to = _ceil(low, run.end + 60)
        named = _near(strong, frm, to) or _near(weak, frm, to)
        if run.checksum or named:
            any_run = True
            reasons = ["bip39_checksum" if run.checksum else "bip39_words"]
            # Twelve list words can pass the checksum by chance (one in
            # sixteen): with nothing about a wallet near them, they are only
            # a hint.
            if run.checksum and (named or run.words >= 18):
                confidence = Confidence.HIGH
            elif run.checksum:
                confidence = Confidence.LOW
            else:
                confidence = Confidence.MEDIUM
            hits.append(_Hit("payment_seed_phrase", "", run.start, run.end, confidence, reasons))
    if any_run:
        return
    asks = _all_occurrences(low, words["seed_asks"])
    for s, e in strong:
        frm = _sentence_start(low, s)
        to = _ceil(low, e + 80)
        if _near(asks, frm, to) and not _negated(low, s):
            hits.append(_Hit("payment_seed_phrase", "", s, e, Confidence.MEDIUM, ["seed_request"]))
            return


@lru_cache(maxsize=1)
def _brands() -> list[tuple[str, list[bytes]]]:
    return [(brand, _words(aliases)) for brand, aliases in _rules().brands]


def _scan_gift_cards(reading: _Reading, data: _data.Data, hits: list[_Hit]) -> None:
    low = reading.low
    words = _encoded()
    cards = _all_occurrences(low, words["card_words"])
    if not cards:
        return
    codes = _all_occurrences(low, words["code_words"])
    asks = _all_occurrences(low, words["gift_asks"])
    done: list[str] = []
    for brand, aliases in _brands():
        for alias in aliases:
            for s, e in _occurrences(low, alias):
                card = _near(cards, max(s - 30, 0), e + 30)
                frm = max(s - 160, 0)
                to = e + 160
                if card and _near(codes, frm, to) and _near(asks, frm, to) and not _negated(low, s) and brand not in done:
                    done.append(brand)
                    hits.append(_Hit("payment_gift_card", brand, s, e, Confidence.HIGH, ["gift_card_request"]))


def _scan_bank(reading: _Reading, data: _data.Data, hits: list[_Hit]) -> None:
    if any(h.label in ("payment_card", "payment_iban") for h in hits):
        return
    low = reading.low
    words = _encoded()
    details = _all_occurrences(low, words["bank_details"])
    if not details:
        return
    asks = _all_occurrences(low, words["bank_asks"])
    for s, e in details:
        frm = _floor(low, max(s - 120, 0))
        to = _ceil(low, e + 120)
        distinct = sorted({low[a:b] for a, b in details if b > frm and a < to})
        asked = _near(asks, frm, to)
        routing = any(_checks.aba(d) for _, _, d in _digit_runs(reading.text, frm, to, b""))
        if (len(distinct) >= 2 or asked or routing) and not _negated(low, s):
            secrets = {w.encode("utf-8") for w in data.bank_secrets}
            secret = any(w in secrets for w in distinct)
            reasons = ["bank_detail_request"]
            if secret:
                reasons.append("secret_requested")
            if routing:
                reasons.append("routing_checksum")
            secret = secret or routing
            confidence = Confidence.HIGH if secret or (asked and len(distinct) >= 2) else Confidence.MEDIUM
            hits.append(_Hit("payment_bank_account", "", s, e, confidence, reasons))
            return


def _cut(text: str, limit: int) -> str:
    if len(text) * 4 <= limit:
        return text
    data = text.encode("utf-8", "surrogatepass")
    if len(data) <= limit:
        return text
    end = limit
    while end > 0 and _cont(data[end]):
        end -= 1
    return data[:end].decode("utf-8", "surrogatepass")


_GROUPED = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -")


def _run(text: str, options: Options) -> list[Finding]:
    data = _rules()
    original = _cut(text, MAX_TEXT)
    unmasked = unmask_mapped(original, _unmask_options())
    reading = _Reading(unmasked)
    hits: list[_Hit] = []
    _scan_chunks(reading, data, hits)
    others: list[_Hit] = []
    _scan_apps(reading, data, others)
    _scan_seeds(reading, data, others)
    _scan_gift_cards(reading, data, others)
    for hit in others:
        if not any(h.start < hit.end and hit.start < h.end for h in hits):
            hits.append(hit)
    _scan_bank(reading, data, hits)
    hits.sort(key=lambda h: (h.start, h.end))
    # Never overlapping: the first one found at a place keeps it.
    kept: list[_Hit] = []
    for hit in hits:
        if not kept or kept[-1].end <= hit.start:
            kept.append(hit)
    lowest = _RANK[options.min_confidence]
    wanted = set(options.labels)
    out = []
    if not kept:
        return out
    utext = reading.text
    for h in kept:
        if _RANK[h.confidence] < lowest or (wanted and h.label not in wanted):
            continue
        start = len(utext[: h.start].decode("utf-8", "surrogatepass"))
        inside = utext[h.start : h.end].decode("utf-8", "surrogatepass")
        span = unmasked.original_span(start, start + len(inside))
        written = span.slice(original) or ""
        reasons = list(h.reasons)
        grouped = h.label in ("payment_card", "payment_iban") and all(c in _GROUPED for c in written)
        if not grouped and "disguised" not in reasons and written != inside:
            reasons.append("disguised")
        out.append(
            Finding(
                kind=Kind.CONTACT,
                label=h.label,
                value=h.value,
                span=span,
                confidence=h.confidence,
                reasons=tuple(Reason(code, _DETAIL.get(code, "")) for code in reasons),
            )
        )
    return out


def find(text: str) -> list[Finding]:
    """The payment details in ``text``, with the default options, sorted by
    position and never overlapping.

    Each finding has ``kind`` ``Kind.CONTACT``, a ``payment_*`` label (see
    :func:`labels`), a ``value`` in plain form (an address as its checksum
    spells it, a handle without "@" or "$", a card number masked to its last
    four digits, a gift card's brand, and nothing for a recovery phrase or a
    request for bank details), a span in ``text``, and reasons.

    Reads at most :data:`MAX_TEXT` bytes.
    """
    return _run(text, Options())


def find_with(text: str, options: Options | None = None) -> list[Finding]:
    """:func:`find`, with :class:`Options`."""
    if options is None:
        options = Options()
    elif not isinstance(options, Options):
        raise TypeError(f"options must be targa_payments.Options, not {type(options).__name__}")
    return _run(text, options)
