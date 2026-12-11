# Changelog

All notable changes to this package. Versions follow [semantic versioning](https://semver.org).

## 0.1.0 (unreleased)

- targa-payments 0.1.0, a port of the Rust crate targa-payments 0.1.0: `find()` and `find_with()` return every payment detail in a text as a `targa_finding.Finding` with a `payment_` label, sorted and never overlapping
- Crypto addresses checked by their own checksums (Bitcoin, EVM chains, TRON, TON, Solana, Litecoin, Dogecoin, XRP), recovery phrases (BIP-39 list and checksum, and requests to type one), payment handles and links (PayPal, Cash App, Venmo, Zelle, Revolut, Wise, UPI, Alipay, WeChat Pay, Pix, QIWI, YooMoney), gift-card requests, IBANs, card numbers (masked), requests for bank details
- `Options`, `labels()`, `reasons()`, `MAX_TEXT`, `UNICODE_VERSION`
- The Rust crate's data files and corpora: the same findings on 10,092 inputs, checked by `tests/test_parity.py`
