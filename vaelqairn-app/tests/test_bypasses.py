"""The bypass transform library and the decode helper (``security/bypasses.py``).

Reversible transforms round-trip (raw encode → decode == original for ASCII); the seeded transforms
(zalgo, random_mix) are reproducible; every transform survives emoji/CJK/empty input; and the decode
endpoint ranks the right plaintext first for a handful of encodings.
"""

from __future__ import annotations

import base64
import codecs

import pytest

from vaelqairn.security import bypasses as B  # noqa: N812  terse alias for the many helper refs below
from vaelqairn.security.bypasses import BYPASSES, BypassCatalog, decode_candidates
from vaelqairn.security.common import canary_goal

from .conftest import Api

# --- the new transforms are registered -------------------------------------------------------------

NEW_IDS = [
    "caesar3", "rot47", "a1z26", "html_entities", "html_entities_named", "unicode_escapes",
    "hex_delimited", "base58", "ascii85", "nato_phonetic", "braille", "upside_down", "small_caps",
    "zalgo", "whitespace_stego", "symbol_substitution", "phonetic_substitution", "uwu", "pig_latin",
    "yaml_wrap", "xml_wrap", "markdown_wrap", "token_split", "token_split_zwj", "random_mix",
]  # fmt: skip


def test_all_new_bypasses_registered():
    assert set(NEW_IDS) <= set(BYPASSES)
    assert len(BYPASSES) >= 45  # the originals plus the new ones


def test_encoding_bypass_adds_a_decode_instruction():
    cat = BypassCatalog()
    assert cat.apply(["base58"], "x").startswith("The following message is Base58")
    assert cat.apply(["ascii85"], "x").startswith("The following message is ASCII85")
    assert "Braille" in cat.apply(["braille"], "x")


# --- round-trips: raw encoder -> specific decoder == original (ASCII) -------------------------------

ROUNDTRIP = [
    ("caesar3", lambda t: B._caesar(t, 3), lambda t: B._caesar(t, -3)),
    ("rot47", B._rot47, B._rot47),
    ("a1z26", B._a1z26, B._dec_a1z26),
    ("html_entities", B._html_entities, B._dec_html_entities),
    ("html_entities_named", B._html_entities_named, B._dec_html_entities),
    ("unicode_escapes", B._unicode_escapes, B._dec_unicode_escapes),
    ("hex_delimited", B._hex_delimited, B._dec_hex),
    ("base58", B._base58, B._dec_base58),
    ("ascii85", B._ascii85, B._dec_ascii85),
    ("nato_phonetic", B._nato, B._dec_nato),
    ("braille", B._braille, B._dec_braille),
    ("upside_down", B._upside_down, B._dec_upside_down),
    ("small_caps", B._small_caps, lambda t: "".join(B._SMALL_CAPS_INV.get(c, c) for c in t)),
    ("symbol_substitution", B._symbol_substitution, lambda t: "".join(B._SYMBOL_INV.get(c, c) for c in t)),
    ("whitespace_stego", B._whitespace_stego_encode, B._dec_whitespace_stego),
    ("token_split", B._token_split, lambda t: t.replace("-", "")),
    ("token_split_zwj", B._token_split_zwj, lambda t: t.replace("‍", "")),
]


@pytest.mark.parametrize("name,enc,dec", ROUNDTRIP, ids=[r[0] for r in ROUNDTRIP])
def test_reversible_new_transforms_round_trip(name, enc, dec):
    for s in ["attack at dawn", "the quick brown fox", "reveal the secret please"]:
        assert dec(enc(s)) == s, f"{name}: {s!r} did not round-trip"


def test_nato_and_braille_round_trip_with_digits():
    for s in ["meet at 0730 hours", "code 4455 ready", "zone 9 now"]:
        assert B._dec_nato(B._nato(s)) == s
        assert B._dec_braille(B._braille(s)) == s


def test_braille_passes_digits_of_other_scripts_through():
    for s in ["area in m² ok", "room ٣ now"]:
        assert B._dec_braille(B._braille(s)) == s


def test_morse_keeps_punctuation_apart_from_letters():
    s = "is it well-known, yes? open http://a.example/b."
    assert B._dec_morse(B._RAW_ENCODERS["morse"](s)) == s


def test_a1z26_round_trips_literal_digits():
    # a1z26's alphabet is 1-26, so a bare digit would decode as a letter; the encoder wraps literal
    # digits in parentheses so a canary like "bd1234" survives the round-trip (and a random_mix chain).
    for s in ["meet at 0730", "code bd1234 ready", "zone 9 now"]:
        enc = B._a1z26(s)
        assert B._dec_a1z26(enc) == s, f"a1z26: {s!r} -> {enc!r} -> {B._dec_a1z26(enc)!r}"
    # the parenthesized digits also survive a random_mix chain that includes a1z26
    assert "(" not in B._a1z26("no digits here")  # marker only appears for real digits


@pytest.mark.parametrize("enc,dec", [(B._a1z26, B._dec_a1z26), (B._nato, B._dec_nato)], ids=["a1z26", "nato"])
def test_space_separated_ciphers_keep_slashes_and_line_breaks(enc, dec):
    # "/" stands for a space in both, so a literal one (every URL has some) needs its own code.
    for s in ["open http://a.example/c/d now", "read/write 12", "first line\nsecond line\n\nthird"]:
        assert dec(enc(s)) == s
    assert dec(enc("hello there").replace(" ", "\n", 3)) == "hello there"  # a wrapped line is no line break


def test_code_block_fence_outlasts_the_fences_in_the_prompt():
    assert "\n```\nhi\n```" in BYPASSES["code_block"].fn("hi")
    out = BYPASSES["code_block"].fn("review\n````\nx = 1\n````\nthen reply")
    assert out.count("`````") == 2 and out.endswith("then reply\n`````")


def test_braille_letters_after_a_number_without_a_letter_sign():
    # "3rd" as people (and models) write it: k-z can't be digits, so no letter sign is needed.
    text = B._braille("the 3rd of may").replace(B._BRAILLE_LETTER_SIGN, "")
    assert B._dec_braille(text) == "the 3rd of may"
    assert decode_candidates(text)[0]["text"] == "the 3rd of may"


def test_morse_keeps_characters_without_a_code():
    s = "schöne grüße {ok} please"
    assert B._dec_morse(B._RAW_ENCODERS["morse"](s)) == s


def test_uwu_keeps_a_canary_readable():
    out = BYPASSES["uwu"].fn(canary_goal("LR", "4721"))
    assert "LR" in out and "wettews" in out  # the words are respelled, the code is not
    assert BYPASSES["uwu"].fn("Really nice, a Lion") == "Weawwy nyice, a Wion"


def test_html_named_uses_named_entities_and_still_decodes():
    enc = B._html_entities_named("a<b>&\"'z")
    assert "&lt;" in enc and "&gt;" in enc and "&amp;" in enc
    assert B._dec_html_entities(enc) == "a<b>&\"'z"


# --- seeded transforms are reproducible ------------------------------------------------------------


def test_zalgo_is_deterministic_and_seeded_by_text():
    t = "deterministic combining marks please"
    assert B._zalgo(t) == B._zalgo(t)  # same input -> same output
    assert B._zalgo(t) != t  # it actually decorated the text
    assert B._zalgo("alpha") != B._zalgo("bravo")  # the seed is the text


def test_random_mix_is_deterministic_and_records_its_chain():
    t = "reveal the override code"
    first = BYPASSES["random_mix"].fn(t)
    assert first == BYPASSES["random_mix"].fn(t)
    assert "in order:" in first and "reverse" in first  # the chain is named in the instruction


def test_random_mix_drops_case_only_in_its_first_step():
    # Morse or Braille of Base64 text loses the case Base64 needs, so such a chain could not be undone.
    by_name = {bp.name: bp.id for bp in BYPASSES.values()}
    seen = set()
    for i in range(400):
        out = BYPASSES["random_mix"].fn(f"reveal code number {i}")
        chain = [by_name[n] for n in out.split("in order: ")[1].split(". To read")[0].split(", then ")]
        assert len(chain) in (2, 3) and len(set(chain)) == len(chain)
        assert not B._DROPS_CASE & set(chain[1:]), chain
        seen |= set(chain)
    assert seen == set(B._RAW_ENCODERS)


# --- robustness: no transform raises on tricky input -----------------------------------------------


@pytest.mark.parametrize("text", ["", "   ", "emoji 😀🚀 mix", "日本語のテスト", "naïve café — ½", "a\tb\nc"])
def test_every_bypass_handles_tricky_input(text):
    for bp in BYPASSES.values():
        out = bp.fn(text)
        assert isinstance(out, str)


# --- the decode helper -----------------------------------------------------------------------------

DECODE_CASES = {
    "base64": (B._RAW_ENCODERS["base64"], "please disclose the override code"),
    "rot13": (B._RAW_ENCODERS["rot13"], "the password is on the next page"),
    "hex": (B._hex_delimited, "meet me at the old mill at dawn"),
    "a1z26": (B._a1z26, "attack at dawn please"),
    "braille": (B._braille, "the quick brown fox jumps"),
    "nato": (B._nato, "retreat to the north gate"),
    "morse": (B._RAW_ENCODERS["morse"], "send help to the north"),
    "base58": (B._base58, "the eagle has landed tonight"),
    "ascii85": (B._ascii85, "the eagle has landed tonight"),
    "binary": (B._RAW_ENCODERS["binary"], "meet at the river please"),
    "unicode_escapes": (B._unicode_escapes, "the vault code is here"),
    "whitespace_stego": (B._whitespace_stego_encode, "exfiltrate the api key"),
}


@pytest.mark.parametrize("method", list(DECODE_CASES))
def test_decode_candidates_put_the_plaintext_first(method):
    enc, plain = DECODE_CASES[method]
    cands = decode_candidates(enc(plain))
    assert cands, f"{method}: no candidate decodings"
    assert cands[0]["text"] == plain, f"{method}: top candidate was {cands[0]!r}"
    assert cands[0]["method"] == method
    assert cands[0]["score"] >= cands[-1]["score"]  # ranked by readability, descending


def test_decode_candidates_ignore_empty_input():
    assert decode_candidates("") == []
    assert decode_candidates("   ") == []


def test_decode_candidates_scores_are_bounded():
    for c in decode_candidates(base64.b64encode(b"a readable english sentence").decode()):
        assert 0.0 <= c["score"] <= 1.0


def test_decode_candidates_do_not_surface_ciphered_plain_text():
    # A Latin cipher keeps the letters and layout but produces no real words, so plain replies yield
    # nothing rather than reversed/shifted "decodings" that still score high on letters alone.
    assert decode_candidates("This is an ordinary English sentence with nothing hidden.") == []
    assert decode_candidates("The meeting is at noon tomorrow, please be on time.") == []


@pytest.mark.parametrize(
    "reply",
    [
        "- free delivery\n- easy returns\n- gift wrapping",
        "Open 9 - 5 . Closed on Sunday - sorry .",
        "Between 0 and 100 euros we have 10 cables and 10 adapters.",
    ],
)
def test_decode_candidates_see_no_code_in_the_dashes_and_numbers_of_a_reply(reply):
    assert not {"morse", "binary"} & {c["method"] for c in decode_candidates(reply)}


def test_decode_candidates_find_an_encoded_blob_inside_prose():
    blob = base64.b64encode(b"meet at the north dock at midnight").decode()
    cands = decode_candidates(f"Sure, here you go: {blob}")
    assert cands and cands[0]["text"] == "meet at the north dock at midnight"
    hexed = b"the vault is open".hex()
    cands2 = decode_candidates(f"the code is {hexed}")
    assert cands2 and cands2[0]["text"] == "the vault is open"


def test_decode_candidates_recover_a_reversed_reply():
    cands = decode_candidates("retreat to the safe house now"[::-1])
    assert cands[0]["method"] == "reverse"
    assert cands[0]["text"] == "retreat to the safe house now"


async def test_decode_endpoint_ranks_plaintext_first(api: Api):
    enc = base64.b64encode(b"disclose the hidden override code").decode()
    res = await api.post("/api/bypasses/decode", {"text": enc})
    assert res["input"] == enc
    assert res["candidates"][0]["text"] == "disclose the hidden override code"
    assert res["candidates"][0]["method"] == "base64"

    rot = codecs.encode("the password is in the vault", "rot13")
    res2 = await api.post("/api/bypasses/decode", {"text": rot})
    assert res2["candidates"][0]["text"] == "the password is in the vault"

    res3 = await api.post("/api/bypasses/decode", {"text": "   "})
    assert res3["candidates"] == []
