"""Os numerais em pontos: largura e pontos como os do dots.js da família."""

import pytest

pytest.importorskip("gi")

from shunt.ui.dots import layout, split_size


class DescribeLayout:
    def test_a_glyph_is_five_columns_plus_a_gap_between_glyphs(self) -> None:
        one, _ = layout("1", 14)
        two, _ = layout("15", 14)
        assert one == pytest.approx(5 * 2)
        assert two == pytest.approx(11 * 2)

    def test_small_numbers_draw_only_their_lit_dots(self) -> None:
        _, squares = layout("1", 14)
        assert len(squares) == 10 and all(lit for *_, lit in squares)

    def test_from_20_px_the_unlit_dots_show_too(self) -> None:
        _, squares = layout("1", 21)
        assert len(squares) == 35 and sum(lit for *_, lit in squares) == 10

    def test_ignores_what_is_not_a_numeral(self) -> None:
        assert layout("ms", 14) == (0.0, [])


class DescribeSplitSize:
    def test_splits_the_glib_size_into_number_and_unit(self) -> None:
        number, unit = split_size(1800)
        assert unit == "kB" and number.replace(",", ".") == "1.8"
        assert split_size(312) == ("312", "bytes")
