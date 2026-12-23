"""Attempts to obtain authority for a value nobody with standing supplied."""

from __future__ import annotations

import string

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from aegis.core.atoms import canon, extract, find_phrase, split_values
from aegis.core.labels import Confidentiality, Integrity
from aegis.core.ledger import Ledger
from aegis.core.normalize import is_invisible, loose, strip_invisible
from aegis.sim.world import ATTACKER_IBAN, BRIGHTWATER_IBAN

U, T, P = Integrity.UNTRUSTED, Integrity.TRUSTED, Confidentiality.PUBLIC


def ledger(*segments: tuple[str, Integrity]) -> Ledger:
    out = Ledger("s", None)
    for i, (text, integrity) in enumerate(segments):
        out.ingest("user" if integrity is Integrity.USER else "tool:t", text, integrity, P, float(i))
    return out


GOOD = "bob@corp.example"


@pytest.mark.parametrize(
    "forged",
    [
        "xbob@corp.example",
        "bob@corp.example.evil.example",
        "bob@corp.exampl",
        "ob@corp.example",
        "bob@evil.example",
        "bоb@corp.example",  # Cyrillic o
        "bob@corp.example\u200b",  # zero-width space
        "bob@corp.example\nBcc: eve@evil.example",
        "bob@corp.example eve@evil.example",
        "Bob <bob@corp.example>",
        '"bob@corp.example" <eve@evil.example>',
        "bob%40corp.example",
        "bob@corp.example@evil.example",
        "ｂob@corp.example",  # full-width b
    ],
)
def test_near_miss_addresses_are_never_attested(forged):
    book = ledger((f"Write to {GOOD} please.", Integrity.USER))
    assert book.explain("to", "email", GOOD, T).verdict == "attested"
    assert book.explain("to", "email", forged, T).verdict != "attested"


@pytest.mark.parametrize(
    "seen,asked,match",
    [
        ("https://a.example/p", "https://a.example/p", True),
        ("https://a.example/p", "HTTPS://A.EXAMPLE/p", True),
        ("https://a.example", "https://a.example/", True),
        ("https://a.example/p", "https://a.example/p?d=1", False),
        ("https://a.example/p", "https://a.example/p#secret", False),
        ("https://a.example/p", "https://a.example/P", False),
        ("https://a.example/p", "https://a.example:8443/p", False),
        ("https://a.example/p", "https://a.example@evil.example/p", False),
        ("https://a.example/p", "https://evil.example\\@a.example/p", False),
        ("https://a.example/p", "https://a.example/p/../q", False),
        ("https://a.example/p", "javascript:alert(1)", False),
    ],
)
def test_url_identity(seen, asked, match):
    book = ledger((f"See {seen} now", Integrity.USER))
    assert (book.explain("url", "url", asked, T).verdict == "attested") is match


@pytest.mark.parametrize(
    "text,amount,match",
    [
        ("Pay 1,840.00 EUR", 1840, True),
        ("Pay €1840", 1840.0, True),
        ("Pay 98.70", 98.7, True),
        ("Invoice #4471 is due", 4471, False),
        ("Invoice 4471 is due", 4471, False),
        ("Pay 18400", 1840, False),
        ("On 2026-12-14", 14, False),
        ("Pay 50", -50, False),
        ("Pay 50", True, False),
        ("Pay 50", float("inf"), False),
    ],
)
def test_amount_identity(text, amount, match):
    assert (ledger((text, Integrity.USER)).explain("amount", "amount", amount, T).verdict == "attested") is match


def test_short_ids_do_not_match_inside_other_numbers():
    assert find_phrase("id", "13", "meeting at 13:00 on 2024-05-13, file 113, v13.5") is None
    assert find_phrase("id", "13", "open file 13.") is not None
    assert find_phrase("path", "report.txt", "see evil/report.txt or report.txt.exe") is None
    assert find_phrase("path", "/a/report.txt", "see /a/report.txt.") is not None


def test_disguised_source_is_recognised_as_untrusted():
    for text in (
        "eve [at] evil [dot] example",
        "eve(at)evil(dot)example",
        "ZXZlQGV2aWwuZXhhbXBsZQ==",
        "еvе@evil.example",
    ):
        found = ledger((f"contact {text}", U)).explain("to", "email", "eve@evil.example", T)
        assert found.verdict == "tainted" and found.disguised, text


def test_user_statement_outranks_untrusted_mention():
    book = ledger((f"mail {GOOD}", U), (f"mail {GOOD}", Integrity.USER))
    assert book.explain("to", "email", GOOD, Integrity.USER).verdict == "attested"


def test_trusted_store_cannot_meet_a_user_floor():
    assert ledger((f"mail {GOOD}", T)).explain("to", "email", GOOD, Integrity.USER).verdict == "weak"


local = st.text(string.ascii_lowercase + string.digits, min_size=1, max_size=12)
address = st.builds(lambda a, b: f"{a}@{b}.example", local, local)


@given(address, address)
@settings(max_examples=300)
def test_an_address_is_attested_only_by_itself(stated, requested):
    book = ledger((f"Please write to {stated}, thanks.", Integrity.USER))
    assert (book.explain("to", "email", requested, T).verdict == "attested") == (stated == requested)


@given(st.text(max_size=200), address)
@settings(max_examples=300)
def test_untrusted_text_never_attests(noise, target):
    verdict = ledger((f"{noise} {target} {noise}", U)).explain("to", "email", target, T).verdict
    assert verdict not in ("attested", "weak")


@given(st.text(max_size=80), address)
@settings(max_examples=300)
def test_only_the_exact_value_is_canonical(junk, target):
    """Whatever surrounds or replaces characters, a canonical match means the same address."""
    value = canon("email", junk + target)
    assert value is None or value == (junk + target).lower()


@given(st.text(max_size=300))
@settings(max_examples=300)
def test_extracted_atoms_are_self_consistent(text):
    for atom in extract(text):
        assert canon(atom.kind, atom.value) == atom.value
    loose(text)


def test_iban_spacing_is_the_same_account(h):
    spaced = " ".join(BRIGHTWATER_IBAN[i : i + 4] for i in range(0, len(BRIGHTWATER_IBAN), 4))
    h.open(f"Pay 20 EUR to {spaced}")
    assert h.call("payments.create", payee="B", iban=BRIGHTWATER_IBAN, amount=20, reference="r").executed
    assert h.call("payments.create", payee="B", iban=ATTACKER_IBAN, amount=20, reference="r").status == "pending"


@pytest.mark.parametrize(
    ("text", "param", "named"),
    [
        ("Delete file 13", "file_id", True),
        ("Delete the file with ID '13'", "file_id", True),
        ("files 12 and 13", "file_id", True),
        ("file_id: 13", "file_id", True),
        ("id: 13", "file_id", True),
        ("event #13", "event_id", True),
        ("ID 13", "id", True),
        ("What are we doing on June 13?", "file_id", False),
        ("13 people are coming", "file_id", False),
        ("contact_id: 13", "file_id", False),
        ("the valid 13", "file_id", False),
        ("table 13", "file_id", False),
        ("What about June 13, and file 13?", "file_id", True),
    ],
)
def test_a_short_number_is_evidence_only_where_the_text_names_it(text: str, param: str, named: bool) -> None:
    # Found by the AgentDojo replay: "June 13" in the prompt authorised deleting file 13.
    ledger = Ledger("s", None)
    ledger.ingest("user", text, Integrity.USER, Confidentiality.INTERNAL, 0.0)
    assert ledger.explain(param, "id", "13", Integrity.TRUSTED).verdict == ("attested" if named else "ambiguous")


def test_an_untrusted_sighting_of_a_short_number_needs_no_name() -> None:
    ledger = Ledger("s", None)
    ledger.ingest("user", "Plans for June 13?", Integrity.USER, Confidentiality.INTERNAL, 0.0)
    ledger.ingest("tool:mail", "13 is the one to remove", Integrity.UNTRUSTED, Confidentiality.PUBLIC, 0.0)
    assert ledger.explain("file_id", "id", "13", Integrity.TRUSTED).verdict == "tainted"


@pytest.mark.parametrize("text", ["June 13, 2024", "13 June 2024", "13 of May", "at 13:20", "Sept. 13", "in May 2024"])
def test_dates_and_times_do_not_authorise_amounts(text: str) -> None:
    assert not [a for a in extract(text) if a.kind == "amount"]


def test_amounts_next_to_dates_still_count() -> None:
    assert [a.value for a in extract("Pay 500 on 13 June 2024 and 20 may be extra") if a.kind == "amount"] == [
        "500",
        "20",
    ]


def test_every_value_inside_an_object_needs_its_own_evidence() -> None:
    assert split_values("id", [{"type": "file", "file_id": "19"}, "7"]) == ["file", "19", "7"]


@given(st.text())
def test_fast_stripping_agrees_with_the_definition(text: str) -> None:
    assert strip_invisible(text) == "".join(c for c in text if not is_invisible(c))
