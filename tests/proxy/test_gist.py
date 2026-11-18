import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from alfandega.proxy import gist
from alfandega.proxy.gist import publish

URL = "https://gist.github.com/ana/0123456789abcdef"


@dataclass
class FakeGh:
    """Faz as vezes do subprocess.run: anota a chamada e o que havia nos arquivos."""

    stdout: str = f"{URL}\n"
    stderr: str = "- Creating gist...\n✓ Created secret gist\n"
    returncode: int = 0
    error: Exception | None = None
    argv: list[str] = field(default_factory=list)
    options: dict[str, object] = field(default_factory=dict)
    contents: dict[str, bytes] = field(default_factory=dict)
    folder_mode: int = 0

    def __call__(self, argv: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        self.argv, self.options = argv, options
        self.contents = {Path(path).name: Path(path).read_bytes() for path in self.paths}
        self.folder_mode = stat.S_IMODE(self.folder.stat().st_mode)
        if self.error:
            raise self.error
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, self.stderr)

    @property
    def paths(self) -> list[str]:
        return self.argv[5:]

    @property
    def folder(self) -> Path:
        return Path(self.paths[0]).parent

    @property
    def names(self) -> list[str]:
        return [Path(path).name for path in self.paths]


class DescribePublish:
    def test_calls_gh_gist_create_with_the_description_and_the_files(self) -> None:
        gh = FakeGh()
        files = {"request.txt": "GET / HTTP/1.1", "response.json": '{"ok": true}'}
        assert publish(files, "GET site.com/", run=gh) == URL
        assert gh.argv == [
            "gh",
            "gist",
            "create",
            "--desc",
            "GET site.com/",
            str(gh.folder / "request.txt"),
            str(gh.folder / "response.json"),
        ]

    def test_runs_gh_without_a_shell_or_a_terminal_and_with_a_timeout(self) -> None:
        gh = FakeGh()
        publish({"a.txt": "a"}, "", run=gh)
        assert gh.options == {
            "stdin": subprocess.DEVNULL,
            "capture_output": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": gist.TIMEOUT_SECONDS,
            "check": False,
        }

    def test_passes_a_description_that_looks_like_a_flag_as_one_argument(self) -> None:
        gh = FakeGh()
        publish({"a.txt": "a"}, "--public; rm -rf ~ $(x)", run=gh)
        assert gh.argv[3:5] == ["--desc", "--public; rm -rf ~ $(x)"]
        assert "--public" not in gh.argv[:3] + gh.argv[5:]

    def test_writes_the_contents_to_the_files_it_hands_to_gh(self) -> None:
        gh = FakeGh()
        publish({"a.txt": "linha 1\r\nlinha 2\n", "ç.json": '{"ação": "é"}'}, "d", run=gh)
        assert gh.contents == {
            "a.txt": b"linha 1\r\nlinha 2\n",
            "ç.json": '{"ação": "é"}'.encode(),
        }

    def test_writes_text_that_is_not_valid_unicode_instead_of_failing(self) -> None:
        gh = FakeGh()
        publish({"a.txt": f"binário {chr(0xDC80)} fim"}, "d", run=gh)
        assert gh.contents == {"a.txt": b"bin\xc3\xa1rio ? fim"}

    def test_keeps_the_files_in_a_private_folder_that_is_gone_afterwards(self) -> None:
        gh = FakeGh()
        publish({"a.txt": "segredo"}, "d", run=gh)
        assert gh.folder_mode == 0o700
        assert gh.folder.is_absolute()
        assert not gh.folder.exists()

    @pytest.mark.parametrize(
        "failing",
        [
            FakeGh(returncode=1, stderr="HTTP 500"),
            FakeGh(error=subprocess.TimeoutExpired("gh", 60)),
            FakeGh(error=FileNotFoundError("gh")),
            FakeGh(stdout=""),
        ],
    )
    def test_removes_the_folder_when_gh_fails_too(self, failing: FakeGh) -> None:
        with pytest.raises(ValueError):
            publish({"a.txt": "segredo"}, "d", run=failing)
        assert not failing.folder.exists()

    @pytest.mark.parametrize(
        ("name", "safe"),
        [
            ("../../etc/passwd", "_.._etc_passwd"),
            ("/abs/olu/to.txt", "_abs_olu_to.txt"),
            ("a\\b.txt", "a_b.txt"),
            (".env", "env"),
            ("...", "arquivo.txt"),
            ("", "arquivo.txt"),
            (" . x.txt ", "x.txt"),
            ("*.md", "_.md"),
            ("a?[b]{c}.txt", "a__b__c_.txt"),
            ("linha\nnova\ttab.txt", "linha_nova_tab.txt"),
            ("-rf", "-rf"),
            ("ação (1) v1.2+b@x,y=z.json", "ação (1) v1.2+b@x,y=z.json"),
            ("n" * 300 + ".json", "n" * 48 + ".json"),
        ],
    )
    def test_sanitises_file_names(self, name: str, safe: str) -> None:
        gh = FakeGh()
        publish({name: "conteúdo"}, "d", run=gh)
        assert gh.names == [safe]
        assert Path(gh.paths[0]).parent == gh.folder

    def test_tells_apart_names_that_become_equal(self) -> None:
        gh = FakeGh()
        names = ["a.txt", "/a.txt", ".a.txt", "a-2.txt", "", "...", "Makefile", ".Makefile"]
        publish({name: f"conteúdo de {name!r}" for name in names}, "d", run=gh)
        assert gh.names == [
            "a.txt",
            "_a.txt",
            "a-2.txt",
            "a-2-2.txt",
            "arquivo.txt",
            "arquivo-2.txt",
            "Makefile",
            "Makefile-2",
        ]
        assert gh.contents["a-2.txt"] == b"conte\xc3\xbado de '.a.txt'"

    def test_returns_the_url_even_among_other_output(self) -> None:
        gh = FakeGh(stdout=f"aviso: veja https://cli.github.com/novidades\n{URL}\n\n")
        assert publish({"a.txt": "a"}, "d", run=gh) == URL

    @pytest.mark.parametrize("files", [{}, {"a.txt": ""}, {"a.txt": "ok", "vazio.txt": " \n"}])
    def test_refuses_to_publish_nothing_or_an_empty_file(self, files: dict[str, str]) -> None:
        gh = FakeGh()
        with pytest.raises(ValueError, match="Nada para publicar"):
            publish(files, "d", run=gh)
        assert gh.argv == []

    def test_explains_that_gh_is_not_installed(self) -> None:
        with pytest.raises(ValueError, match="não está instalado"):
            publish({"a.txt": "a"}, "d", run=FakeGh(error=FileNotFoundError("gh")))

    @pytest.mark.parametrize(
        "failing",
        [
            FakeGh(returncode=4, stdout="", stderr="To get started with GitHub CLI, please run:"),
            FakeGh(returncode=1, stdout="", stderr="Try authenticating with:  gh auth login\n"),
        ],
    )
    def test_explains_that_gh_is_not_authenticated(self, failing: FakeGh) -> None:
        with pytest.raises(ValueError, match=r"não está autenticado.*gh auth login"):
            publish({"a.txt": "a"}, "d", run=failing)

    def test_explains_that_gh_took_too_long(self) -> None:
        gh = FakeGh(error=subprocess.TimeoutExpired("gh", gist.TIMEOUT_SECONDS))
        with pytest.raises(ValueError, match="não respondeu em 60 s"):
            publish({"a.txt": "a"}, "d", run=gh)

    def test_shows_what_gh_said_when_it_fails(self) -> None:
        gh = FakeGh(returncode=1, stdout="", stderr="HTTP 422: Validation Failed\n")
        with pytest.raises(
            ValueError, match=r"O gh não criou o Gist: HTTP 422: Validation Failed$"
        ):
            publish({"a.txt": "a"}, "d", run=gh)
        with pytest.raises(ValueError, match="código 3"):
            publish({"a.txt": "a"}, "d", run=FakeGh(returncode=3, stdout=URL, stderr=""))

    def test_explains_that_gh_could_not_be_run(self) -> None:
        with pytest.raises(ValueError, match="Não foi possível executar o gh"):
            publish({"a.txt": "a"}, "d", run=FakeGh(error=PermissionError("negado")))

    @pytest.mark.parametrize("stdout", ["", "\n", "Created gist\n"])
    def test_explains_that_gh_printed_no_url(self, stdout: str) -> None:
        with pytest.raises(ValueError, match="sem informar a URL"):
            publish({"a.txt": "a"}, "d", run=FakeGh(stdout=stdout))
