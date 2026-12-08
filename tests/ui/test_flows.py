from dataclasses import replace

import pytest

pytest.importorskip("gi")

from shunt.core.settings import HIGHLIGHT_COLORS
from shunt.ui.app import STYLE_FILE
from shunt.ui.flows import FlowBrowser, micro_width, row_classes, tone_of
from shunt.ui.window import APP_ICON, ICONS_DIRECTORY

from .test_chart import _row

ROW = _row(started=0, duration_ms=10)


class DescribeToneOf:
    @pytest.mark.parametrize(
        ("status", "tone"),
        [
            ("200", ""),
            ("304", ""),
            ("", ""),
            ("404", "warning"),
            ("503", "error"),
            ("erro", "error"),
        ],
    )
    def test_colours_only_what_went_wrong(self, status: str, tone: str) -> None:
        assert tone_of(replace(ROW, status=status)) == tone

    def test_a_paused_request_asks_for_attention_whatever_its_status(self) -> None:
        assert tone_of(replace(ROW, status="500", intercepted=True)) == "attention"


class DescribeRowClasses:
    def test_a_plain_row_has_none(self) -> None:
        assert row_classes(ROW) == []

    def test_keeps_the_manual_mark_next_to_the_stripe(self) -> None:
        paused = replace(ROW, color="verde", intercepted=True)
        assert row_classes(paused) == ["gt-mark-verde", "gt-row-attention"]

    def test_a_failed_connection_gets_the_error_stripe_but_a_5xx_does_not(self) -> None:
        assert row_classes(replace(ROW, status="erro")) == ["gt-row-error"]
        assert row_classes(replace(ROW, status="503")) == []


@pytest.mark.gui  # monta widgets: precisa de um display
class DescribeOriginTally:
    def test_a_folder_shows_a_breakpoint_while_a_request_under_it_has_one(self) -> None:
        browser = FlowBrowser(lambda: None, lambda _expression: None)
        paused_later = replace(ROW, path="/v2/pedidos", breakpoint=True)
        browser.upsert(paused_later)
        host = browser._root.folders[ROW.host]
        assert host.has_breakpoint and host.folders["v2"].has_breakpoint
        browser.upsert(replace(paused_later, breakpoint=False))
        assert not host.has_breakpoint and host.count == "1"
        browser.remove_flows({ROW.id})
        assert browser._root.breakpoints == 0 and browser._root.count == "0"


@pytest.mark.gui
class DescribeSessionExtras:
    def test_the_session_card_adds_up_requests_bytes_and_failures(self) -> None:
        browser = FlowBrowser(lambda: None, lambda _expression: None)
        assert not browser.totals_card.get_visible()
        browser.upsert(replace(ROW, size=1000))
        browser.upsert(replace(ROW, id="2", size=800, status="erro"))
        assert browser.totals_card.get_visible()
        figures = [value.get_property("text") for value, _unit in browser.totals]
        assert [figure.replace(",", ".") for figure in figures] == [
            "2",
            "1.8",
            "1",
        ]  # a vírgula vem da língua
        browser.remove_flows({"2"})
        assert browser._root.size == 1000 and browser._root.failed == 0

    def test_the_strip_points_at_a_paused_request_until_it_is_the_open_one(self) -> None:
        browser = FlowBrowser(lambda: None, lambda _expression: None)
        browser.upsert(ROW)
        browser.upsert(replace(ROW, id="p", path="/pausada", intercepted=True))
        strip = browser.paused_strip
        assert strip.get_reveal_child() and strip.flow_id == "p"
        browser.select("p")
        assert not strip.get_reveal_child()
        browser.select(ROW.id)
        assert strip.get_reveal_child()
        browser.upsert(replace(ROW, id="p", path="/pausada", intercepted=False))
        assert not strip.get_reveal_child()


def test_every_highlight_colour_has_a_mark_style() -> None:
    styles = STYLE_FILE.read_text()
    for name in HIGHLIGHT_COLORS:
        assert f"--gt-mark-{name}:" in styles
        assert f".gt-mark-{name} " in styles


def test_the_desktop_entry_names_an_icon_the_app_ships() -> None:
    entry = (STYLE_FILE.parents[2] / "packaging" / "shunt.desktop").read_text()
    assert f"Icon={APP_ICON}\n" in entry and f"StartupWMClass={APP_ICON}\n" in entry
    assert (ICONS_DIRECTORY / "hicolor/scalable/apps" / f"{APP_ICON}.svg").is_file()
    assert (ICONS_DIRECTORY / "hicolor/symbolic/apps" / f"{APP_ICON}-symbolic.svg").is_file()


class DescribeMicroWidth:
    def test_grows_with_the_log_of_the_duration_between_3_and_40_px(self) -> None:
        assert micro_width(None) == 0
        assert micro_width(0) == 3
        assert micro_width(9) == 10
        assert micro_width(999) == 30
        assert micro_width(10**9) == 40
