"""Inputs built to make a careless scanner slow (the Rust crate's
tests/pathological.rs). A text is read up to MAX_TEXT bytes, a candidate
joins at most fourteen pieces and every word list is searched once."""

import time

import targa_payments as tp

SIZE = 100_000
LIMIT = 10.0  # seconds; leaves room for a slow machine

PIECES = [
    "a", "a ", "1", "1 ", "1111 ", "1-", "4111 ", "0x", "0xab ", "abcd ", "ABcd ", "1Boa ", "bc1q", "bc1q ", "T",
    "r", "EQ", "0:", "-1:", "@", "a@b ", "a@ybl ", "$a ", "$", "pix ", "chave ", "zelle ", "zelle 1", "venmo @",
    "paypal.me/", "paypal.me/a ", "cash.app/$", "qiwi 7", "4100 ", "微信", "微信支付", "支付宝 1", "abandon ",
    "abandon, ", "1. abandon ", "seed phrase ", "steam card code send ", "card number cvv ", "DE89 ",
    "GB82 WEST ", "​", "１", "-", " ", "\n", ".", "never ", "никогда ",
]


def fill(piece):
    return piece * (SIZE // len(piece) + 1)


def test_long_inputs_finish_fast():
    slowest = 0.0
    for piece in PIECES:
        text = fill(piece)
        start = time.perf_counter()
        found = tp.find(text)
        took = time.perf_counter() - start
        slowest = max(slowest, took)
        assert took < LIMIT, (piece, took)
        for f in found:
            assert f.span is not None and f.span.slice(text) is not None
            assert f.span.byte_end <= tp.MAX_TEXT + 8
    print(f"slowest {slowest:.2f} s")


def test_one_long_token_of_each_kind():
    for c in "a1f0@$一я１_-x":
        start = time.perf_counter()
        tp.find(c * SIZE)
        assert time.perf_counter() - start < LIMIT, c


def test_odd_text():
    for text in ["", " ", "\x00", "\ud800", "a\ud800b TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW", "﻿" * 10, "\U0010ffff"]:
        tp.find(text)
