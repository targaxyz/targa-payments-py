"""The checks behind the findings, on published vectors (the Rust crate's
unit tests, in Python)."""

from targa_payments import _checks as c
from targa_payments import _data


def test_sha256_and_keccak():
    assert c.sha256(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert c.keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    fox = b"The quick brown fox jumps over the lazy dog"
    assert c.keccak256(fox).hex() == "4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15"
    assert len(c.keccak256(b"a" * 200)) == 32  # longer than one block
    assert len(c.keccak256(b"a" * 136)) == 32  # exactly one block


def test_known_addresses():
    r = c.recognise_address
    assert r("1BoatSLRHtKNngkdXEeobR76b53LETtpyT").label == "payment_btc"
    assert r("1BoatSLRHtKNngkdXEeobR76b53LETtpyU") is None
    assert r("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").reason == "bech32_checksum"
    assert r("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").value == "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    assert r("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0").reason == "bech32m_checksum"
    assert r("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5") is None
    eth = r("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    assert (eth.label, eth.checked) == ("payment_evm", True)
    assert r("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD") is None
    lower = r("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed")
    assert lower.value == "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" and not lower.checked
    assert r("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").label == "payment_xrp"
    assert r("TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW").label == "payment_tron"
    assert r("0:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8") is not None
    assert r("EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N").label == "payment_ton"
    assert r("EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2M") is None
    assert r("4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T").label == "payment_sol"


def test_look_alikes():
    for text in [
        "c17bee71e060cb29c711dc8757bc9869ae34d0a5",
        "0xb067e82ff9225c45509ea70fc81499237155ba41639c368a47b092217dc0149b",
        "QvEniRDeoaBY87JUY1x6y6L5",
        "5faa371e-3293-4535-aba2-8e4de563bc82",
        "a" * 44,
    ]:
        assert c.recognise_address(text) is None, text


def test_banks():
    def lengths(country):
        return {"DE": 22, "GB": 22, "FR": 27}.get(country)

    assert c.iban("DE89370400440532013000", lengths)
    assert c.iban("GB82WEST12345698765432", lengths)
    assert not c.iban("DE89370400440532013001", lengths)
    assert not c.iban("DE8937040044053201300", lengths)
    assert not c.iban("XX89370400440532013000", lengths)
    assert c.luhn("4111111111111111") and c.network("4111111111111111") == "visa"
    assert c.luhn("378282246310005") and c.network("378282246310005") == "amex"
    assert c.luhn("5555555555554444") and c.network("5555555555554444") == "mastercard"
    assert not c.luhn("4111111111111112")
    assert c.network("4111111111111") is None  # 13-digit Visa numbers are retired
    assert c.network("2201382000000013") == "mir"
    assert c.cpf("52998224725") and c.cpf("11144477735")
    assert not c.cpf("52998224724") and not c.cpf("11111111111")
    assert c.cnpj("12345678000195") and not c.cnpj("12345678000196")
    assert c.aba("021000021") and not c.aba("021000022")


def test_bip39():
    index = _data.bip39_index()
    assert len(index) == 2048 and index[b"abandon"] == 0 and index[b"zoo"] == 2047
    assert b"bitcoin" not in index

    def runs(text):
        return c.seed_runs(text.encode(), index)

    run = runs(" ".join(["abandon"] * 11 + ["about"]))
    assert len(run) == 1 and run[0].checksum and run[0].words == 12
    assert not runs(" ".join(["abandon"] * 12))[0].checksum
    long = ("legal winner thank year wave sausage worth useful " * 3).split()[:23] + ["title"]
    assert runs(" ".join(long))[0].checksum and runs(" ".join(long))[0].words == 24
    numbered = " ".join(f"{i}. {w}" for i, w in enumerate(["abandon"] * 11 + ["about"], 1))
    assert runs(numbered)[0].checksum
    assert runs("tent rope lantern blanket knife") == []
