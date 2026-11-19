"""Auditoria pelo leitor de tela: abre uma prancha e lê a árvore de acessibilidade (AT-SPI).

    .venv/bin/python design/a11y.py                 # estado "padrao"
    .venv/bin/python design/a11y.py pausada --all   # outro estado, com a árvore inteira

Roda numa sessão D-Bus e num display virtuais próprios, com o barramento e o registro de
acessibilidade iniciados à mão (fora de uma sessão com systemd eles não sobem sozinhos).
Lista o que o Orca leria e aponta controles sem nome. Precisa de dbus-run-session,
xvfb-run e at-spi2-core.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve()
NAMED_ROLES = {
    "push button",
    "toggle button",
    "check box",
    "radio button",
    "menu item",
    "check menu item",
    "entry",
    "password text",
    "combo box",
    "spin button",
    "slider",
    "switch",
    "page tab",
    "link",
    "tree table",
    "image",
}


def walk(node: object, depth: int, found: list[tuple[int, str, str, str]]) -> None:
    from gi.repository import Atspi

    assert isinstance(node, Atspi.Accessible)
    try:
        showing = node.get_state_set().contains(Atspi.StateType.SHOWING)
        if showing:
            found.append((depth, node.get_role_name(), node.get_name(), node.get_description()))
        count = min(node.get_child_count(), 80)  # listas longas: o começo basta
    except Exception:
        return
    for index in range(count):
        child = node.get_child_at_index(index)
        if child is not None:
            walk(child, depth + 1, found)


def audit(state: str, show_all: bool) -> int:
    import gi

    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi

    for program in ("/usr/lib/at-spi-bus-launcher", "/usr/lib/at-spi2-registryd"):
        args = [program, "--launch-immediately"] if "launcher" in program else [program]
        subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.5)
    environment = os.environ | {"GTK_A11Y": "atspi", "GDK_BACKEND": "x11"}
    app = subprocess.Popen(
        [sys.executable, str(HERE.with_name("screens.py")), state],
        env=environment,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        target = None
        for _attempt in range(40):
            time.sleep(0.5)
            desktop = Atspi.get_desktop(0)
            names = (desktop.get_child_at_index(i) for i in range(desktop.get_child_count()))
            # O app aparece com o nome do programa (o Python que roda as pranchas).
            target = next((a for a in names if a and "python" in (a.get_name() or "")), None)
            if target is not None and target.get_child_count() > 0:
                break
        if target is None:
            print("O app não apareceu no barramento de acessibilidade.")
            return 1
        time.sleep(3)  # a prancha semeia os dados depois de abrir
        found: list[tuple[int, str, str, str]] = []
        walk(target, 0, found)
        unnamed = [
            (role, desc)
            for _d, role, name, desc in found
            if role in NAMED_ROLES and not name.strip()
        ]
        print(f"{len(found)} objetos visíveis; {len(unnamed)} controles sem nome")
        for role, description in unnamed:
            print(f"  sem nome: {role} {description!r}")
        if show_all:
            for depth, role, name, description in found:
                extra = f"  ({description})" if description else ""
                print(f"{'  ' * min(depth, 24)}{role}: {name!r}{extra}")
        return 1 if unnamed else 0
    finally:
        app.terminate()


def main() -> None:
    state = next((arg for arg in sys.argv[1:] if not arg.startswith("--")), "padrao")
    if "--inner" not in sys.argv:
        command = ["dbus-run-session", "--", "xvfb-run", "-a", "-s", "-screen 0 1920x1200x24"]
        command += [sys.executable, str(HERE), *sys.argv[1:], "--inner"]
        environment = os.environ | {"GSK_RENDERER": "cairo"}
        sys.exit(subprocess.run(command, env=environment, stderr=subprocess.DEVNULL).returncode)
    sys.exit(audit(state, "--all" in sys.argv))


if __name__ == "__main__":
    main()
