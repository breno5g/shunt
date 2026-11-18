import pytest

pytest.importorskip("gi")

from alfandega.proxy.engine import FlowRow
from alfandega.ui.chart import bar_span


def _row(started: float, duration_ms: int | None) -> FlowRow:
    return FlowRow(
        id="id",
        method="GET",
        host="http://a",
        path="/",
        status="200",
        content_type="",
        size=0,
        started=started,
        duration_ms=duration_ms,
        intercepted=False,
        matches=True,
        focused=False,
        color="",
        notes="",
        session=1,
        extra=(),
    )


class DescribeBarSpan:
    def test_places_the_bar_proportionally_to_the_period(self) -> None:
        assert bar_span(_row(12.0, 500), first_start=10.0, total_seconds=4.0) == (0.5, 0.125)

    def test_keeps_instant_or_unfinished_requests_visible(self) -> None:
        assert bar_span(_row(10.0, None), 10.0, 4.0) == (0.0, 0.004)

    def test_fills_the_chart_when_there_is_no_period(self) -> None:
        assert bar_span(_row(10.0, 0), 10.0, 0.0) == (0.0, 1.0)
