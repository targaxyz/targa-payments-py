"""Replays the corpora of the Rust crate (tests/data/, copied unchanged) and
checks the same figures as its tests/corpus.rs. ``pytest -s`` prints them."""

import targa_payments as tp
from conftest import load
from targa_finding import Confidence


def measure(split):
    r = dict(items=0, items_found=0, items_label=0, entries=0, entries_found=0, extra=0, honest=0, honest_any=0,
             honest_medium=0)
    for entry in load(f"{split}_positive.json"):
        found = tp.find(entry["text"])
        r["entries"] += 1
        complete = True
        matched = [False] * len(found)
        for e in entry["expect"]:
            r["items"] += 1
            exact = next((i for i, f in enumerate(found) if f.label == e["label"] and f.value == e["value"]), None)
            if exact is not None:
                r["items_found"] += 1
                r["items_label"] += 1
                matched[exact] = True
                continue
            complete = False
            label = next((i for i, f in enumerate(found) if f.label == e["label"]), None)
            if label is not None:
                r["items_label"] += 1
                matched[label] = True
        r["entries_found"] += complete
        r["extra"] += matched.count(False)
    for entry in load(f"{split}_honest.json"):
        found = tp.find(entry["text"])
        r["honest"] += 1
        if found:
            r["honest_any"] += 1
            r["honest_medium"] += any(f.confidence >= Confidence.MEDIUM for f in found)
    print(split, r)
    return r


def test_build_corpus():
    r = measure("build")
    assert r["honest_medium"] * 100 <= r["honest"]
    # Rust: 310 items, 99.4% found, 99.3% of entries complete, 0 extra; honest 1 low.
    assert r == dict(items=310, items_found=308, items_label=308, entries=300, entries_found=298, extra=0,
                     honest=300, honest_any=1, honest_medium=0)


def test_setaside_corpus():
    # Measured once when the rules were done; compared with Rust, not tuned against.
    r = measure("setaside")
    assert r == dict(items=126, items_found=124, items_label=124, entries=120, entries_found=118, extra=0,
                     honest=120, honest_any=0, honest_medium=0)


def test_honest_lines():
    lines = [e["text"] for f in ("contacts_innocents", "contacts_innocents_2", "profile_fields")
             for e in load(f"honest/{f}.json")]
    lines += load("honest/links_innocent.json")["lines"]
    alarms = low = 0
    for line in lines:
        found = tp.find(line)
        if any(f.confidence >= Confidence.MEDIUM for f in found):
            alarms += 1
        elif found:
            low += 1
    assert (len(lines), alarms, low) == (2556, 1, 0)  # Rust: 1 of 2,556, 0 low
