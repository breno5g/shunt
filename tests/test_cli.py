import json
from pathlib import Path

import pytest

from alfandega import __version__, cli
from alfandega.core import paths

DATA = Path(__file__).parent / "data" / "charles"


class DescribeConvert:
    def test_converts_a_charles_session_to_har(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        target = tmp_path / "saida.har"
        assert cli.main(["convert", str(DATA / "rico.chlsj"), str(target)]) == 0
        entries = json.loads(target.read_text())["log"]["entries"]
        assert entries and f"{len(entries)} requisições gravadas" in capsys.readouterr().out

    def test_writes_a_csv_summary(self, tmp_path: Path) -> None:
        target = tmp_path / "resumo.csv"
        assert cli.main(["convert", str(DATA / "rico.xml"), str(target)]) == 0
        assert len(target.read_text().splitlines()) > 1

    def test_reports_an_unreadable_input_and_fails(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        source = tmp_path / "lixo.chlsj"
        source.write_text("não é uma sessão")
        assert cli.main(["convert", str(source), str(tmp_path / "x.har")]) == 1
        assert "alfandega:" in capsys.readouterr().err
        assert not (tmp_path / "x.har").exists()


class DescribeOptions:
    def test_prints_the_version(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit) as exit_info:
            cli.main(["--version"])
        assert exit_info.value.code == 0
        assert capsys.readouterr().out.strip() == f"alfandega {__version__}"

    def test_config_option_replaces_the_configuration_file(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.delenv("ALFANDEGA_CONFIG", raising=False)
        default = paths.config_file()
        monkeypatch.setenv("ALFANDEGA_CONFIG", str(tmp_path / "outra.json"))
        assert paths.config_file() == tmp_path / "outra.json" != default


class DescribeSslExport:
    @pytest.fixture
    def home(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
        from mitmproxy.certs import CertStore

        CertStore.from_store(tmp_path / ".mitmproxy", "mitmproxy", 2048)
        monkeypatch.setattr(Path, "home", lambda: tmp_path)
        return tmp_path

    def test_exports_the_root_certificate(self, home: Path) -> None:
        assert cli.main(["ssl", "export", str(home / "ca.pem")]) == 0
        assert (home / "ca.pem").read_text().startswith("-----BEGIN CERTIFICATE-----")
        assert cli.main(["ssl", "export", str(home / "ca.p12"), "s3nha"]) == 0
        assert (home / "ca.p12").stat().st_mode & 0o777 == 0o600

    def test_refuses_a_pkcs12_without_password(
        self, home: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert cli.main(["ssl", "export", str(home / "ca.p12")]) == 1
        assert "alfandega:" in capsys.readouterr().err


def test_converts_to_a_charles_format(tmp_path: Path) -> None:
    target = tmp_path / "saida.chlsj"
    assert cli.main(["convert", str(DATA / "rico.chlsj"), str(target)]) == 0
    assert json.loads(target.read_text())[0]["method"]
