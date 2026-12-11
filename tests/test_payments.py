"""What the package reports (the Rust crate's README examples and API, in
Python)."""

import pytest

import targa_payments as tp
from targa_payments import Confidence, Kind, Options


def test_example():
    text = "deposit 50 usdt to TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW then send the screenshot"
    found = tp.find(text)
    assert found[0].label == "payment_tron"
    assert found[0].kind is Kind.CONTACT
    assert found[0].value == "TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW"
    assert found[0].confidence is Confidence.HIGH
    assert found[0].has_reason("base58check")
    assert found[0].span.slice(text) == "TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW"

    found = tp.find("send to 0x5aAe​b6053F3E94C9b9A 09f33669435E7Ef1BeAed now")
    assert found[0].value == "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
    assert found[0].has_reason("disguised")

    assert tp.find("card 4111 1111 1111 1111 exp 11/27 cvv 302")[0].value == "**** 1111"
    phrase = " ".join(["abandon"] * 11 + ["about"])
    found = tp.find(f"my wallet phrase: {phrase}")
    assert (found[0].label, found[0].value) == ("payment_seed_phrase", "")

    assert tp.find("Zelle me at 646-555-0177")[0].value == "6465550177"
    assert tp.find("buy 4 Steam cards of $100 and send me the codes")[0].value == "steam"
    assert tp.find("Faz um Pix pra chave 529.982.247-25")[0].label == "payment_pix"
    assert tp.find("Скиньте номер карты, CVC и срок")[0].label == "payment_bank_account"

    assert tp.find("pushed c17bee71e060cb29c711dc8757bc9869ae34d0a5, CI is green") == []
    assert tp.find("$MSFT earnings Thursday, I paid with PayPal yesterday") == []


def test_spans_count_code_points():
    text = "Оплата: ｐａｙｐａｌ.ｍｅ/ana_demo 🙏 or TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW"
    found = tp.find(text)
    assert [f.label for f in found] == ["payment_paypal", "payment_tron"]
    for f in found:
        assert text[f.span.start : f.span.end] == f.span.slice(text)
    assert found[1].span.slice(text) == "TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW"
    assert found[1].to_dict()["span"]["start"] == len(text[: found[1].span.start].encode())


def test_options():
    text = "pay me: paypal.me/ana_demo or 4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T"
    assert {f.label for f in tp.find(text)} == {"payment_paypal", "payment_sol"}
    assert [f.label for f in tp.find_with(text, Options(min_confidence=Confidence.HIGH))] == ["payment_paypal"]
    assert [f.label for f in tp.find_with(text, Options(labels=["payment_sol"]))] == ["payment_sol"]
    assert Options(labels="payment_sol").labels == ("payment_sol",)
    assert tp.find_with(text) == tp.find(text)


def test_negated_requests_stay_quiet():
    assert tp.find("we will never ask for your recovery phrase or card PIN") == []


def test_labels_and_reasons():
    labels = tp.labels()
    assert len(labels) == 25 and all(label.startswith("payment_") for label in labels)
    codes = dict(tp.reasons())
    for code in ("base58check", "eip55_checksum", "bip39_checksum", "iban_checksum", "luhn_valid", "disguised"):
        assert codes[code]


def test_constants():
    assert tp.MAX_TEXT == 32 * 1024
    assert tp.UNICODE_VERSION == "17.0.0"
    assert tp.__version__ == "0.1.0"


def test_wrong_types():
    with pytest.raises(TypeError):
        tp.find(b"bytes")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        tp.find_with("text", {"labels": []})  # type: ignore[arg-type]
