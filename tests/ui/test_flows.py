from dataclasses import replace

import pytest

pytest.importorskip("gi")

from alfandega.core.settings import HIGHLIGHT_COLORS
from alfandega.ui.app import STYLE_FILE
from alfandega.ui.flows import FlowBrowser, row_classes, tone_of
from alfandega.ui.window import APP_ICON, ICONS_DIRECTORY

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
        assert row_classes(paused) == ["alf-mark-verde", "alf-row-attention"]

    def test_a_failed_connection_gets_the_error_stripe_but_a_5xx_does_not(self) -> None:
        assert row_classes(replace(ROW, status="erro")) == ["alf-row-error"]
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


def test_every_highlight_colour_has_a_mark_style() -> None:
    styles = STYLE_FILE.read_text()
    for name in HIGHLIGHT_COLORS:
        assert f"--alf-mark-{name}:" in styles
        assert f".alf-mark-{name} " in styles


def test_the_desktop_entry_names_an_icon_the_app_ships() -> None:
    entry = (STYLE_FILE.parents[2] / "packaging" / "alfandega.desktop").read_text()
    assert f"Icon={APP_ICON}\n" in entry and f"StartupWMClass={APP_ICON}\n" in entry
    assert (ICONS_DIRECTORY / "hicolor/scalable/apps" / f"{APP_ICON}.svg").is_file()
    assert (ICONS_DIRECTORY / "hicolor/symbolic/apps" / f"{APP_ICON}-symbolic.svg").is_file()
