import pytest

from nemesis.playbooks import (
    PlaybookError,
    _parse,
    all_playbooks,
    load_playbook,
    playbook_menu,
)

EXPECTED = {
    "sqli": ("SQL Injection", "high"),
    "ssti": ("Server-Side Template Injection", "high"),
    "idor": ("Insecure Direct Object Reference", "medium"),
    "xss": ("Cross-Site Scripting", "medium"),
    "ssrf": ("Server-Side Request Forgery", "high"),
    "file_upload": ("Unrestricted File Upload", "high"),
    "command_injection": ("OS Command Injection", "high"),
}


def test_bundled_playbooks_match_the_expected_catalog():
    books = all_playbooks()
    assert {b.name for b in books} == set(EXPECTED)
    for book in books:
        title, severity = EXPECTED[book.name]
        assert (book.title, book.severity) == (title, severity)
        assert book.summary
        assert book.body and not book.body.startswith("---")
        assert "##" in book.body


def test_menu_names_every_playbook_and_load_is_case_insensitive():
    menu = playbook_menu()
    for name in EXPECTED:
        assert f"- {name}:" in menu
    assert load_playbook("SQLI").name == "sqli"
    assert load_playbook(" IDOR ").name == "idor"


def test_unknown_playbook_lists_available_names():
    with pytest.raises(PlaybookError, match="unknown playbook"):
        load_playbook("phishing")
    with pytest.raises(PlaybookError, match="sqli"):
        load_playbook("phishing")


@pytest.mark.parametrize("text,needle", [
    ("no front matter", "missing YAML front matter"),
    ("---\nname: [broken\n---\nbody\n", "invalid YAML"),
    ("---\n- list\n---\nbody\n", "must be a mapping"),
    ("---\nname: x\ntitle: T\nsummary: S\n---\nbody\n", "missing fields: severity"),
    ("---\nname: x\ntitle: T\nsummary: S\nseverity: extreme\n---\nbody\n",
     "invalid severity"),
    ("---\nname: x\ntitle: T\nsummary: S\nseverity: high\n---\n", "empty body"),
])
def test_malformed_playbooks_are_refused(text, needle):
    with pytest.raises(PlaybookError, match=needle):
        _parse("bad", text)
