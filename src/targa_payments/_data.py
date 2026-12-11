"""Reads and checks ``data/payments.json``: the payment apps and their words,
UPI handles, gift-card brands, the words of seed-phrase and bank-detail
requests, and IBAN lengths. The same file and the same checks as the Rust
crate."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files

#: Every payment label, in a fixed order.
LABELS: tuple[str, ...] = (
    "payment_btc",
    "payment_evm",
    "payment_tron",
    "payment_ton",
    "payment_sol",
    "payment_ltc",
    "payment_doge",
    "payment_xrp",
    "payment_seed_phrase",
    "payment_paypal",
    "payment_cashapp",
    "payment_venmo",
    "payment_zelle",
    "payment_revolut",
    "payment_wise",
    "payment_upi",
    "payment_alipay",
    "payment_wechat_pay",
    "payment_pix",
    "payment_qiwi",
    "payment_yoomoney",
    "payment_gift_card",
    "payment_iban",
    "payment_card",
    "payment_bank_account",
)

#: What may follow an app's name as its handle.
TAKES = frozenset(
    ["email", "us_phone", "cn_phone", "ru_phone", "at_handle", "cashtag", "wechat_id", "pix_key", "yoomoney_wallet", "vpa", "link"]
)


class DataError(ValueError):
    """The data file is broken."""


@dataclass(frozen=True)
class App:
    label: str
    names: tuple[str, ...]
    links: tuple[str, ...]
    takes: tuple[str, ...]


@dataclass(frozen=True)
class Data:
    """The whole data file, words already normalized."""

    apps: tuple[App, ...]
    wechat_payment_words: tuple[str, ...]
    upi_handles: tuple[str, ...]
    brands: tuple[tuple[str, tuple[str, ...]], ...]
    card_words: tuple[str, ...]
    code_words: tuple[str, ...]
    gift_asks: tuple[str, ...]
    seed_words: tuple[str, ...]
    seed_context: tuple[str, ...]
    seed_asks: tuple[str, ...]
    bank_details: tuple[str, ...]
    bank_secrets: tuple[str, ...]
    bank_asks: tuple[str, ...]
    negations: tuple[str, ...]
    card_context: tuple[str, ...]
    solana_context: tuple[str, ...]
    iban_lengths: dict[str, int]


def _ascii_lower(s: str) -> str:
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _strings(value: dict, key: str) -> list[str]:
    items = value.get(key)
    if items is None:
        return []
    if not isinstance(items, list) or not all(isinstance(s, str) for s in items):
        raise DataError(f'"{key}" must be a list of strings')
    return items


def _section(root: dict, key: str) -> dict:
    if key not in root:
        raise DataError(f'missing "{key}"')
    return root[key]


def _list(value: dict, key: str, normalize: Callable[[str], str]) -> tuple[str, ...]:
    out: list[str] = []
    for word in _strings(value, key):
        n = normalize(word)
        if not n.strip():
            raise DataError(f'"{key}": empty word')
        if n not in out:
            out.append(n)
    return tuple(out)


def load(text: str, normalize: Callable[[str], str]) -> Data:
    """Reads the data file. ``normalize`` turns a word into the form the text
    is matched in (unmasked, lower case)."""
    root = json.loads(text)
    version = root.get("version")
    if isinstance(version, bool) or version != 1:
        raise DataError('"version" must be 1')
    apps = []
    for label, app in _section(root, "apps").items():
        if label not in LABELS:
            raise DataError(f'unknown label "{label}"')
        takes = _strings(app, "takes")
        for take in takes:
            if take not in TAKES:
                raise DataError(f'{label}: unknown handle kind "{take}"')
        links = tuple(_ascii_lower(link) for link in _strings(app, "links"))
        if ("link" in takes) == (not links):
            raise DataError(f'{label}: "link" in takes and the list of links go together')
        apps.append(App(label, _list(app, "names", normalize), links, tuple(takes)))
    gift = _section(root, "gift_cards")
    brands_section = _section(gift, "brands")
    brands = tuple((brand, _list(brands_section, brand, normalize)) for brand in brands_section)
    seed = _section(root, "seed")
    bank = _section(root, "bank")
    iban_lengths: dict[str, int] = {}
    for country, length in _section(root, "iban_lengths").items():
        if isinstance(length, bool) or not isinstance(length, (int, float)):
            raise DataError(f"iban_lengths: {country} needs a number")
        if len(country) != 2 or not all("A" <= c <= "Z" for c in country) or not 15 <= length <= 34:
            raise DataError(f"iban_lengths: bad entry {country}")
        iban_lengths[country] = int(length)
    data = Data(
        apps=tuple(apps),
        wechat_payment_words=_list(root, "wechat_payment_words", normalize),
        upi_handles=tuple(_ascii_lower(h) for h in _strings(root, "upi_handles")),
        brands=brands,
        card_words=_list(gift, "card_words", normalize),
        code_words=_list(gift, "code_words", normalize),
        gift_asks=_list(gift, "asks", normalize),
        seed_words=_list(seed, "words", normalize),
        seed_context=_list(seed, "context", normalize),
        seed_asks=_list(seed, "asks", normalize),
        bank_details=_list(bank, "details", normalize),
        bank_secrets=_list(bank, "secrets", normalize),
        bank_asks=_list(bank, "asks", normalize),
        negations=_list(root, "negations", normalize),
        card_context=_list(root, "card_context", normalize),
        solana_context=_list(root, "solana_context", normalize),
        iban_lengths=iban_lengths,
    )
    for secret in data.bank_secrets:
        if secret not in data.bank_details:
            raise DataError(f'bank secret "{secret}" must also be a bank detail')
    return data


@lru_cache(maxsize=1)
def bip39_index() -> dict[bytes, int]:
    """The BIP-39 English list, word to index."""
    words = files("targa_payments").joinpath("data", "bip39-english.txt").read_text(encoding="utf-8").split()
    return {w.encode("ascii"): i for i, w in enumerate(words)}


def bundled_text() -> str:
    return files("targa_payments").joinpath("data", "payments.json").read_text(encoding="utf-8")
