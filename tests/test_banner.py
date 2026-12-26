import io

import pytest
from rich.console import Console
from typer.testing import CliRunner

from nemesis import banner
from nemesis.cli import app


@pytest.mark.parametrize("width", [200, 119, 118, 80, 78, 77, 50, 34])
def test_logo_fits_the_terminal(width):
    lines = banner.render(width).plain.splitlines()
    assert max(len(line) for line in lines) <= width


@pytest.mark.parametrize("rows", [banner.BIG_MARK, banner.MARK])
def test_art_and_colour_mask_line_up(rows):
    assert all(len(glyphs) == len(mask) for glyphs, mask in rows)
    assert len({len(glyphs) for glyphs, _ in rows}) == 1


def test_wordmark_rows_have_one_width():
    assert len({len(row) for row in banner.WORDMARK}) == 1


def test_wide_terminals_get_the_mark_and_the_wordmark():
    first_rows = banner.render(119).plain.splitlines()
    assert any("█" in row and any("\u2800" < ch <= "\u28ff" for ch in row) for row in first_rows)


def test_terminals_without_unicode_get_the_name_only():
    assert banner.render(120, unicode=False).plain.startswith("N E M E S I S")


def test_nothing_is_printed_when_output_is_not_a_terminal():
    out = io.StringIO()
    banner.show(Console(file=out, force_terminal=False))
    assert out.getvalue() == ""


def test_logo_is_printed_to_a_terminal():
    out = io.StringIO()
    banner.show(Console(file=out, force_terminal=True, width=100))
    assert "authorized red team agent" in out.getvalue()


def test_bare_command_shows_help():
    result = CliRunner().invoke(app, [])
    assert result.exit_code == 0
    assert "Usage:" in result.output
    assert "scope" in result.output
