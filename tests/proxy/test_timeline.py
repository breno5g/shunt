"""As fases do tempo de uma requisição, para a régua da Visão geral."""

from mitmproxy import http
from mitmproxy.test import tflow

from shunt.proxy.engine import timeline


def _flow(server_opened_at: float = 100.003, answered: bool = True) -> http.HTTPFlow:
    flow = tflow.tflow(resp=answered)
    flow.request.timestamp_start, flow.request.timestamp_end = 100.0, 100.002
    server = flow.server_conn
    server.timestamp_start = server_opened_at
    server.timestamp_tcp_setup, server.timestamp_tls_setup = 100.011, 100.025
    if flow.response:
        flow.response.timestamp_start, flow.response.timestamp_end = 100.040, 100.042
    return flow


class DescribeTimeline:
    def test_a_fresh_connection_shows_every_phase_in_order(self) -> None:
        assert timeline(_flow()) == (
            ("send", 0, 2),
            ("connect", 3, 11),
            ("tls", 11, 25),
            ("wait", 25, 40),
            ("receive", 40, 42),
        )

    def test_a_reused_connection_waits_right_after_the_request(self) -> None:
        assert timeline(_flow(server_opened_at=90.0)) == (
            ("send", 0, 2),
            ("wait", 2, 40),
            ("receive", 40, 42),
        )

    def test_without_a_response_only_the_request_is_known(self) -> None:
        assert [key for key, *_ in timeline(_flow(answered=False))] == ["send", "connect", "tls"]
