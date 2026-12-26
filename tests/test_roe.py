import ipaddress

import pytest

from nemesis.roe import RulesOfEngagement, ScopeError


def make_roe(**kw):
    base = dict(
        engagement="t",
        operator="op@example.com",
        in_scope=("*.example.com", "203.0.113.0/24"),
        out_of_scope=("admin.example.com", "203.0.113.1"),
    )
    base.update(kw)
    return RulesOfEngagement.from_dict(base)


def test_hostname_glob_in_scope():
    r = make_roe()
    assert r.is_target_in_scope("www.example.com")
    assert r.is_target_in_scope("http://api.example.com/login")


def test_explicit_exclusion_wins():
    r = make_roe()
    assert not r.is_target_in_scope("admin.example.com")


def test_cidr_membership():
    r = make_roe()
    assert r.is_target_in_scope("203.0.113.42")
    assert not r.is_target_in_scope("203.0.113.1")      # excluded
    assert not r.is_target_in_scope("198.51.100.7")     # not in any range


def test_out_of_scope_default_deny():
    r = make_roe()
    assert not r.is_target_in_scope("evil.test")
    assert not r.is_target_in_scope("")


def test_assert_target_raises():
    r = make_roe()
    with pytest.raises(ScopeError):
        r.assert_target("notmine.test")


def test_missing_required_fields():
    with pytest.raises(ScopeError):
        RulesOfEngagement.from_dict({"engagement": "x"})


def test_cidr_target_must_fit_inside_scope():
    r = make_roe(out_of_scope=())
    assert r.is_target_in_scope("203.0.113.0/24")
    assert r.is_target_in_scope("203.0.113.64/26")
    assert not r.is_target_in_scope("203.0.112.0/23")
    assert not r.is_target_in_scope("0.0.0.0/0")


def test_cidr_target_overlapping_an_exclusion_is_refused():
    r = make_roe()
    assert not r.is_target_in_scope("203.0.113.0/24")
    assert r.is_target_in_scope("203.0.113.128/25")


def test_cidr_target_refused_when_exclusion_is_an_address_glob():
    r = make_roe(out_of_scope=("203.0.113.1?",))
    assert not r.is_target_in_scope("203.0.113.0/24")


def test_testable_targets_carves_out_exclusions():
    r = make_roe()
    parts = r.testable_targets("203.0.113.0/24")
    assert parts and all(r.is_target_in_scope(p) for p in parts)
    assert sum(ipaddress.ip_network(p).num_addresses for p in parts) == 255
    assert r.testable_targets("www.example.com") == ["www.example.com"]
    assert make_roe(out_of_scope=("203.0.0.0/16",)).testable_targets("203.0.113.0/24") == []


def test_url_and_port_patterns_still_require_the_host_to_match():
    r = make_roe(in_scope=("https://app.example.com/*", "api.example.com:8443"))
    assert r.is_target_in_scope("https://app.example.com/login")
    assert not r.is_target_in_scope("https://evil.test/https://app.example.com/")
    assert r.is_target_in_scope("https://api.example.com:8443")
    assert not r.is_target_in_scope("api.example.com:22")


@pytest.mark.parametrize("field, value", [
    ("allow_exploitation", "false"),
    ("allow_exploitation", "true"),
    ("allow_exploitation", 1),
    ("allow_exploitation", None),
    ("max_intrusiveness", "3"),
    ("max_intrusiveness", True),
    ("max_intrusiveness", 0),
    ("max_intrusiveness", 6),
    ("in_scope", "www.example.com"),
    ("in_scope", [["www.example.com"]]),
    ("out_of_scope", "admin.example.com"),
    ("out_of_scope", [""]),
])
def test_wrongly_typed_fields_are_refused(field, value):
    with pytest.raises(ScopeError, match=field):
        make_roe(**{field: value})


def test_empty_out_of_scope_key_means_no_exclusions():
    assert make_roe(out_of_scope=None).out_of_scope == ()


def test_roe_that_is_not_a_mapping_is_refused(tmp_path):
    p = tmp_path / "roe.yaml"
    p.write_text("")
    with pytest.raises(ScopeError):
        RulesOfEngagement.from_file(p)
