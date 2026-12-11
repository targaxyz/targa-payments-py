"""Every input in parity.json.gz gives exactly the findings the Rust crate
gives.

parity.json.gz holds the texts of the Rust crate's corpora, texts of
targa-testdata, seeded random mixtures and disguises (addresses cut into
groups, full-width, invisible characters), odd and long inputs, each with
the Rust crate's output (serde JSON: spans in UTF-8 bytes). It is written by
a small Rust program that calls targa-payments 0.1.0 from crates.io.
"""

import gzip
import json

import targa_payments as tp
from conftest import HERE


def test_same_findings_as_rust():
    with gzip.open(HERE / "parity.json.gz", "rt", encoding="utf-8") as f:
        cases = json.load(f)
    assert len(cases) > 10_000
    assert sum(bool(c["expect"]) for c in cases) > 500
    labels = {f["label"] for c in cases for f in c["expect"]}
    assert labels == set(tp.labels())
    bad = []
    for case in cases:
        got = [f.to_dict() for f in tp.find(case["text"])]
        if got != case["expect"]:
            bad.append((case["text"], case["expect"], got))
    report = "\n".join(f"{t!r}\n  rust:   {e}\n  python: {g}" for t, e, g in bad[:10])
    assert not bad, f"{len(bad)} of {len(cases)} differ:\n{report}"
