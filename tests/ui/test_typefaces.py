"""As fontes da família vêm com o app e se registram sem instalar nada."""

from shunt.ui import typefaces


class DescribeRegister:
    def test_ships_both_families_and_their_licences(self) -> None:
        names = {path.name for path in typefaces.FONTS_DIRECTORY.iterdir()}
        assert {"HankenGrotesk[wght].ttf", "Newsreader[opsz,wght].ttf"} <= names
        assert {"OFL-HankenGrotesk.txt", "OFL-Newsreader.txt"} <= names

    def test_adds_the_folder_to_this_process_fontconfig(self) -> None:
        assert typefaces.register() is True
