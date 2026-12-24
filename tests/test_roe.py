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
