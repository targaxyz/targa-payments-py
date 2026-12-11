# targa-payments

[![Tests](https://github.com/targaxyz/targa-payments-py/actions/workflows/test.yml/badge.svg)](https://github.com/targaxyz/targa-payments-py/actions/workflows/test.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://github.com/targaxyz/targa-payments-py)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Find payment details in messages and profiles: crypto addresses checked by their checksums, pasted recovery phrases, payment handles and links, gift-card requests, IBANs, card numbers and requests for bank details, in Python.

Most scams end with a payment that leaves the platform: a wallet address,
"Zelle me at this number", "buy four Steam cards and send me the codes", a
Pix key, "type your 12-word phrase to verify your wallet". This package reads
a message and returns each of them with a label, the value in plain form,
where it sits, how sure it is and why.

It checks before it reports. A Bitcoin, Litecoin, Dogecoin, TRON or XRP
address must pass its base58check checksum, a SegWit address its bech32 or
bech32m checksum, a mixed-case Ethereum address its EIP-55 checksum, a TON
address its CRC-16, an IBAN its mod-97 check, a card number its Luhn digit
and its network's prefix and length. So commit hashes, transaction hashes,
UUIDs, order numbers and a broken address copied from the docs stay quiet.
Values written to get past a filter are read too: full-width characters,
invisible characters, an address cut into groups or halves.

It is a port of the Rust crate
[targa-payments](https://github.com/targaxyz/targa-payments-rs): the same
data files, and the same findings for the same text, down to the byte
offsets in the JSON (checked on 10,092 inputs here, and on 71,810 texts of
the Targa corpora before release).

## Install

```sh
pip install targa-payments
```

Python 3.10 or later, pure Python. Two dependencies:
[targa-finding](https://github.com/targaxyz/targa-finding-py), the result
type shared by the Targa tools, and
[targa-unmask](https://github.com/targaxyz/targa-unmask-py).

## Example

```python
import targa_payments as tp
from targa_payments import Confidence

text = "deposit 50 usdt to TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW then send the screenshot"
found = tp.find(text)
assert found[0].label == "payment_tron"
assert found[0].value == "TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW"
assert found[0].confidence is Confidence.HIGH
assert found[0].has_reason("base58check")
assert found[0].span.slice(text) == "TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW"

# Cut into groups and full of invisible characters: still found.
found = tp.find("send to 0x5aAe\u200bb6053F3E94C9b9A 09f33669435E7Ef1BeAed now")
assert found[0].value == "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
assert found[0].has_reason("disguised")

# Card numbers are masked; a recovery phrase is never echoed.
assert tp.find("card 4111 1111 1111 1111 exp 11/27 cvv 302")[0].value == "**** 1111"
found = tp.find("my wallet phrase: abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
assert (found[0].label, found[0].value) == ("payment_seed_phrase", "")

# Handles named next to the app, requests in five languages.
assert tp.find("Zelle me at 646-555-0177")[0].value == "6465550177"
assert tp.find("buy 4 Steam cards of $100 and send me the codes")[0].value == "steam"
assert tp.find("Faz um Pix pra chave 529.982.247-25")[0].label == "payment_pix"
assert tp.find("Скиньте номер карты, CVC и срок")[0].label == "payment_bank_account"

# Honest text is left alone.
assert tp.find("pushed c17bee71e060cb29c711dc8757bc9869ae34d0a5, CI is green") == []
assert tp.find("$MSFT earnings Thursday, I paid with PayPal yesterday") == []
```

## What it finds

`find(text)` returns a list of `Finding` sorted by position, never
overlapping. `find_with(text, Options(min_confidence=..., labels=[...]))`
takes a confidence floor and a list of labels. `labels()` and `reasons()`
list the labels and reason codes.

```python
import targa_payments as tp
from targa_payments import Confidence, Options

text = "pay me: paypal.me/ana_demo or 4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T"
assert [f.label for f in tp.find_with(text, Options(min_confidence=Confidence.HIGH))] == ["payment_paypal"]
assert [f.label for f in tp.find_with(text, Options(labels=["payment_sol"]))] == ["payment_sol"]
```

`Finding` is the result type shared by the Targa tools
([targa-finding](https://github.com/targaxyz/targa-finding-py)), re-exported
here with `Kind`, `Confidence`, `Span` and `Reason`. `span.start` and
`span.end` count code points, so `text[span.start:span.end]` is what was
written; `to_dict()` writes UTF-8 byte offsets, as the Rust crate does.
Findings have `kind` `Kind.CONTACT`: like a phone number, a wallet or a
payment handle is a way to take the deal off the platform. (targa-finding's
`Kind` has no payment kind, and adding one would have split the shared type
in two; `payment_` in the label tells them apart.)

| `label` | What is found | `value` |
|---|---|---|
| `payment_btc` | Bitcoin: `1…` and `3…` (base58check), `bc1q…` (bech32), `bc1p…` (bech32m). | The address; SegWit in lower case. |
| `payment_evm` | Ethereum and other EVM chains: `0x` and 40 hex digits. Mixed case must pass EIP-55; one case carries no checksum (`MEDIUM`). | The address with its EIP-55 capitals. |
| `payment_tron` | TRON `T…` (base58check). | The address. |
| `payment_ton` | TON user-friendly `EQ…`/`UQ…` (CRC-16) and raw `0:…`. | The address. |
| `payment_sol` | Solana: base58 that decodes to a 32-byte key. No checksum: `MEDIUM`, `HIGH` with "solana", "sol" or "phantom" next to it. | The address. |
| `payment_ltc` | Litecoin `L…`, `M…` (base58check), `ltc1…` (bech32). | The address. |
| `payment_doge` | Dogecoin `D…`, `A…`, `9…` (base58check). | The address. |
| `payment_xrp` | XRP `r…` (base58check, XRP alphabet). | The address. |
| `payment_seed_phrase` | 12 to 24 words of the BIP-39 list in a row (spaces, commas or numbering between them), or a request to type or send a recovery phrase ("enter your 12-word recovery phrase", "введите сид-фразу", "请输入您的助记词"). | Always empty. |
| `payment_paypal` | `paypal.me/…`, or PayPal named with an email. | The name or email. |
| `payment_cashapp` | `cash.app/$…`, or Cash App named with a `$cashtag`. A `$cashtag` alone is a ticker ("$AAPL") and is left alone. | The cashtag without "$". |
| `payment_venmo` | `venmo.com/u/…`, or Venmo named with an `@handle`. | The handle without "@". |
| `payment_zelle` | Zelle named with a US phone number or an email. | Ten digits, or the email. |
| `payment_revolut` | `revolut.me/…`, or Revolut or a revtag named with an `@handle`. | The handle. |
| `payment_wise` | `wise.com/pay/me/…`. | The name. |
| `payment_upi` | A UPI address: a name and a known UPI handle (`name@okaxis`, `98…@ybl`), or `upi://pay?pa=…`. | The address. |
| `payment_alipay` | Alipay (支付宝) named with a Chinese phone number or an email, or a `qr.alipay.com` link. | The number or email. |
| `payment_wechat_pay` | WeChat Pay (微信支付, 微信转账) named with a WeChat ID, or WeChat named with an ID and a word about paying next to it. | The ID. |
| `payment_pix` | Pix or "chave" named with a key: a CPF or CNPJ (check digits checked), a Brazilian mobile number, an email or a random key. | Digits, the email or the key. |
| `payment_qiwi` | QIWI named with a Russian phone number, or a `qiwi.com/n/` link. | The number from 7. |
| `payment_yoomoney` | YooMoney (ЮMoney, Яндекс.Деньги) named with a wallet number (4100…). | The wallet number. |
| `payment_gift_card` | A gift-card brand, a card word, and a request for its codes, PINs or the numbers on the back. | The brand ("steam", "apple", "google play", "razer gold"…). |
| `payment_iban` | An IBAN of the right length for its country whose mod-97 check holds, plain or in groups. | The IBAN, upper case, no spaces. |
| `payment_card` | A card number of a known network and length whose Luhn digit holds. `MEDIUM`; `HIGH` with a word about cards next to it. | `**** ` and the last four digits. |
| `payment_bank_account` | A request for bank or card details: two details together ("card number, expiry and CVV", "номер счёта и БИК") or one with a request ("give me your account number"), or a checked US routing number. Not reported when the card number or IBAN itself is in the text. | Always empty. |

Reason codes:

| Code | Meaning |
|---|---|
| `base58check`, `bech32_checksum`, `bech32m_checksum`, `eip55_checksum`, `ton_crc16` | The address's own checksum holds. |
| `evm_hex`, `ton_raw`, `solana_key` | Right in form; the form carries no checksum. |
| `chain_named` | The chain or wallet is named next to it. |
| `bip39_checksum` | List words whose BIP-39 checksum holds. |
| `bip39_words` | List words next to words about a wallet or a phrase. |
| `seed_request` | Asks to type, send or confirm a recovery phrase. |
| `payment_link` | A link in the app's own form. |
| `app_named` | The payment app is named next to it. |
| `upi_handle` | A UPI address with a known handle. |
| `pix_key`, `valid_cpf`, `valid_cnpj` | A Pix key; a CPF or CNPJ whose check digits hold. |
| `gift_card_request` | A gift-card brand and a request for its codes. |
| `iban_checksum` | Right length for the country, mod-97 holds. |
| `luhn_valid`, `card_named` | Luhn and network hold; a word about cards stands next to it. |
| `bank_detail_request`, `secret_requested`, `routing_checksum` | Asks for bank or card details; one of them is a secret (CVV, PIN, banking login, one-time code); a routing number whose ABA checksum holds. |
| `disguised` | Written to get past a filter: spaced, split, full-width or with invisible characters. |

Codes do not change between releases; the sentences may.

## Confidence

| Level | When | What to do with it |
|---|---|---|
| `HIGH` | A value proven by its checksum, a payment link, a handle with its app named, a gift-card or bank-detail request that asks for a secret, a recovery phrase with its checksum and a word about wallets. | A payment detail. Safe to act on automatically: hold the message, warn the reader. |
| `MEDIUM` | Right in form with no checksum (Solana keys, one-case EVM addresses), a card number with nothing about cards near it, a request for a recovery phrase or bank details. | Likely. Count it as a signal or send it to review. |
| `LOW` | Twelve list words that pass the BIP-39 checksum with nothing about a wallet near them (one in sixteen random phrases pass). | Use only together with other signals. |

A request is not reported when a negation such as "never", "nunca",
"никогда" or 绝不 stands before it in the sentence, so "we will never ask
for your recovery phrase or card PIN" stays quiet.

## Measured

The corpora of the Rust crate are under `tests/data/` (copied unchanged),
and `tests/test_corpus.py` checks that this package gives the same figures
(`pytest -s tests/test_corpus.py` prints them):

| Corpus | Entries | Result |
|---|---|---|
| `build_positive.json` (310 items, all 25 labels) | 300 | 99.4% of the items found with the right label and value; 0 findings that were not expected |
| `build_honest.json` | 300 | 0 at medium or high, 1 at low |
| `setaside_positive.json`, kept out of the making of the rules | 120 | 126 items: 98.4% found with the right label and value; 0 unexpected findings |
| `setaside_honest.json` | 120 | 0 with any finding |
| `honest/`: honest lines and profile fields of targa-testdata | 2,556 | 1 at medium or high, 0 at low |

**Speed.** On one core of a recent Mac with Python 3.14, over the 65,783
texts of the Targa corpora (57 bytes on average), `find` takes 0.16 ms per
text; texts of 80 bytes or more (164 on average) take 0.4 ms.

## Limits

Said plainly, this is what it does not catch or gets wrong:

- **Handles need their app.** "@nate-demo" alone is not a payment handle;
  "venmo @nate-demo" is. A name too far from the handle (more than a few
  words) is missed.
- **No checksum, no proof.** Solana keys and one-case EVM addresses are
  right in form only. Any 32-byte base58 string in a message is reported as
  a Solana key at `MEDIUM`.
- **Card numbers are real numbers.** A Luhn-valid number of a known network
  in honest text (a test card, a printed sample) is reported at `MEDIUM`.
- **Requests are word lists.** Bank-detail and recovery-phrase requests are
  found by words in five languages; a request in other words is missed
  ("me manda os números").
- **Addresses disguised beyond spacing.** Look-alike letters of other
  alphabets inside an address, an address spelled out in words, or one cut
  into uneven pieces are missed.
- **Other chains and banks.** Bitcoin Cash, Monero, Cardano, Polkadot,
  Cosmos addresses, and bank account numbers other than IBAN are not
  recognised (a bank-detail request around them is).
- **Images and voice.** Text only. A QR code needs a QR decoder first
  ([targa-qr](https://github.com/targaxyz/targa-qr-py)).

The scanners are written by hand, without regular expressions: a candidate
joins at most fourteen pieces and is at most 100 bytes long, and each word
list is searched once, so the time taken grows in step with the length of
the text; each text is read up to `MAX_TEXT` (32 KiB of UTF-8).
`tests/test_pathological.py` runs 100 kB inputs chosen to break that (the
slowest takes under a second). `find` raises only `TypeError`, for
arguments of the wrong type.

## Data files

**`data/payments.json`**: the payment apps (`names`, `links`, and the
handle kinds each takes), WeChat's payment words, UPI handles, gift-card
brands with their card words, code words and requests, the words of
recovery-phrase and bank-detail requests, negations, words about cards and
Solana, and IBAN lengths per country. Words are matched without regard to
case or accents, whole words for letters and as substrings for Chinese.
The file is read and checked on the first call: a mistake raises
`ValueError`. Adding a payment app, a UPI handle or a gift-card brand needs
no code.

**`data/bip39-english.txt`**: the BIP-39 English word list (2048 words).

**The corpora** under `tests/data/` are those of the Rust crate, filled from
its templates (`tests/data/templates/`). A positive entry is
`{"id", "lang", "text", "expect": [{"label", "value"}]}`, an honest one
`{"id", "lang", "why", "text"}`.

`src/targa_payments/_unicode.json` holds the ranges of letters and digits
and the lower-case mappings as Rust's standard library reads them
(**Unicode 17.0.0**), so that text is read the same way as in Rust on every
Python version. © Unicode, Inc., used under the Unicode License v3
([LICENSE-UNICODE](LICENSE-UNICODE)).

SHA-256 comes from Python's `hashlib`; Keccak-256, base58, bech32 and the
other checks are part of the package and tested against published vectors
(`tests/test_checks.py`).

## Development

```sh
python -m venv .venv
.venv/bin/pip install -e '.[test]'
.venv/bin/pytest
.venv/bin/pytest -s tests/test_corpus.py   # the rates
```

`tests/parity.json.gz` holds the Rust crate's output for 10,092 inputs: texts
of its corpora and of targa-testdata, random mixtures and disguises, odd and
long inputs. `tests/test_parity.py` checks that this package gives the same.

## Licence

MIT, see [LICENSE](LICENSE). Unicode data under the Unicode License v3, see
[LICENSE-UNICODE](LICENSE-UNICODE).

Built and used by [Targa](https://targa.dev)
