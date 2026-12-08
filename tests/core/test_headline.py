"""O título em palavras do alto do detalhe."""

from shunt.core.headline import Headline, headline


class DescribeHeadline:
    def test_uses_the_protocol_phrase_in_sentence_case_with_the_last_word_apart(self) -> None:
        assert headline("404") == Headline("Not", "found", "O servidor não achou o recurso.")
        assert headline("500").lead == "Internal server"
        assert headline("500").emphasis == "error"

    def test_a_one_word_phrase_is_all_emphasis(self) -> None:
        assert headline("200") == Headline("", "OK", "")

    def test_a_status_the_protocol_does_not_know_still_reads(self) -> None:
        assert headline("599") == Headline("Status", "599", "")

    def test_paused_says_where_it_stopped(self) -> None:
        assert headline("", intercepted=True).emphasis == "antes de enviar"
        assert headline("200", intercepted=True).emphasis == "antes de entregar"

    def test_failed_and_in_flight_requests(self) -> None:
        assert headline("erro").emphasis == "resposta"
        assert headline("").lead == "Esperando a"
