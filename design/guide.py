"""Guia de design do Alfândega: fundações e componentes, desenhados com os widgets do app.

    .venv/bin/python design/guide.py                 # abre o guia
    .venv/bin/python design/guide.py --dark          # força o tema escuro (ou --light)
    .venv/bin/python design/guide.py --shot PASTA    # grava um PNG por seção e sai

Os tokens e as classes vêm de alfandega/ui/style.css, e os componentes são os do app
(FlowBrowser, TimelineChart), não cópias: o que aparece aqui é o que o app desenha.
"""

from __future__ import annotations

import sys
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, GLib, Gtk  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from alfandega.core.settings import HIGHLIGHT_COLORS as MARKS  # noqa: E402
from alfandega.proxy.engine import FlowRow  # noqa: E402
from alfandega.ui.app import STYLE_FILE  # noqa: E402
from alfandega.ui.chart import TimelineChart  # noqa: E402
from alfandega.ui.flows import FlowBrowser, tone_of  # noqa: E402
from alfandega.ui.window import EmptyState  # noqa: E402

GUIDE_CSS = """
.guide-section { background-color: var(--window-bg-color); padding: 24px; }
.guide-swatch { min-width: 56px; min-height: 30px; border-radius: 6px;
  box-shadow: inset 0 0 0 1px var(--border-color); }
.guide-ruler { min-height: 12px; border-radius: 2px; background-color: var(--accent-bg-color); }
.guide-shape { min-width: 64px; min-height: 40px; background-color: var(--alf-tone-neutral-bg);
  box-shadow: inset 0 0 0 1px var(--border-color); }
"""

# (token, de onde vem, para que serve). "adw" = definido pelo libadwaita, usado pelo nome dele.
COLOURS: list[tuple[str, list[tuple[str, str, str]]]] = [
    (
        "Superfícies e linhas (libadwaita)",
        [
            ("--window-bg-color", "adw", "Fundo da janela e dos painéis"),
            ("--view-bg-color", "adw", "Listas, corpo da mensagem, editores"),
            ("--headerbar-bg-color", "adw", "Barra do topo"),
            ("--sidebar-bg-color", "adw", "Barra lateral de origens"),
            ("--card-bg-color", "adw", "Listas em caixa das configurações"),
            ("--popover-bg-color", "adw", "Menus, popovers e diálogos"),
            ("--border-color", "adw · texto a 15%", "Bordas e divisórias (uma só espessura)"),
        ],
    ),
    (
        "Marca",
        [
            (
                "--accent-bg-color",
                "nosso · #1a7a72",
                "Ação principal, seleção, alternadores ligados",
            ),
            ("--accent-color", "derivado", "Texto e ícones na cor da marca; anel de foco a 50%"),
        ],
    ),
    (
        "Situação",
        [
            ("--alf-tone-neutral-bg", "nosso", "Correu bem: 1xx, 2xx, 3xx — sem cor de propósito"),
            ("--alf-tone-attention-bg", "nosso", "O app espera por você: requisição pausada"),
            ("--alf-tone-warning-bg", "nosso", "O cliente errou: 4xx"),
            ("--alf-tone-error-bg", "nosso", "Servidor ou conexão falhou: 5xx, erro"),
            ("--success-color", "adw", "Confirmações pontuais (certificado instalado)"),
            ("--warning-color", "adw", "Texto de aviso"),
            ("--error-color", "adw", "Texto de erro, campo inválido"),
            ("--destructive-bg-color", "adw", "Ação destrutiva, só em confirmação"),
        ],
    ),
    (
        "Marcação manual (a que já existe, agora como token)",
        [
            (f"--alf-mark-{name}", "nosso · paleta GNOME a 32%", f"Linha marcada: {name}")
            for name in MARKS
        ],
    ),
    (
        "Gráfico de tempo",
        [
            ("--alf-chart-bar", "nosso · texto a 35%", "Barra comum"),
            ("--alf-chart-current", "nosso", "Requisição selecionada"),
            ("--alf-chart-error", "nosso", "Requisição que falhou"),
        ],
    ),
]

TYPE = [
    ("title-1", "Nenhuma requisição ainda", "Título de estado vazio"),
    ("title-2", "Controle de acesso", "Título de página de diálogo"),
    ("title-4", "Resposta", "Título de painel"),
    ("heading", "Proxies externos", "Título de grupo num formulário; cabeçalho de coluna"),
    ("body", "Usar como proxy do sistema (GNOME)", "Texto da interface e linhas da lista"),
    ("dim-label", "application/json · 12,4 kB", "Informação secundária (texto a 55%)"),
    ("caption", "período: 1 284 ms · 37 requisições", "Legendas e rodapés"),
    (
        "monospace",
        "GET https://api.exemplo.com/v2/pedidos?pagina=3",
        "O que veio do fio: detalhe, editores, comandos",
    ),
    (
        "numeric",
        "200    12,4 kB    1 284 ms",
        "Números em colunas: largura fixa, alinhados à direita",
    ),
]

SPACE = [
    (3, "Dentro de pílulas; entre ícone e texto colado"),
    (6, "Entre itens de um mesmo grupo; padding de célula"),
    (12, "Margem de conteúdo; entre controles de um formulário"),
    (18, "Entre grupos de um formulário"),
    (24, "Margem de página de diálogo; entre seções"),
    (36, "Respiro de estado vazio"),
]

RADIUS = [
    ("--alf-radius-tag · 6 px", "6px", "Pílulas de status e método"),
    ("botão e campo · 9 px", "9px", "libadwaita"),
    ("cartão e lista em caixa · 12 px", "12px", "libadwaita"),
    ("--window-radius · 15 px", "15px", "Janela, diálogo, popover (libadwaita)"),
    ("total", "9999px", "Contadores e indicadores redondos"),
]

LAYOUT = [
    ("Janela", "1500 × 850 (o que já é); mínimo útil 900 × 560"),
    ("Barra lateral de origens", "260 px, recolhível"),
    ("Lista de requisições", "mínimo 480 px"),
    ("Painel de detalhe", "mínimo 420 px; divisória arrastável, posição lembrada"),
    ("Linha da lista", "densa: .data-table do GTK (2 px de padding vertical na célula)"),
    (
        "Diálogo pequeno / médio / grande",
        "520 / 760 / 1000 px (os que já existem; o de 900 vira 1000)",
    ),
    ("Faixa de situação", "3 px na borda inicial da linha"),
]

MOTION = [
    "Nenhuma animação própria: só as transições do libadwaita "
    "(abrir diálogo, trocar de aba, toast).",
    "Linhas novas entram na lista sem animar: com tráfego intenso, movimento vira ruído.",
    "Carregando: Adw.Spinner no lugar do conteúdo, mantendo o tamanho exato da peça.",
    "“Reduzir animações” do sistema desliga tudo, sem tratamento nosso.",
]

WRITING = [
    ("Ações são verbos no infinitivo, dizendo o objeto", "Limpar a sessão", "Limpar"),
    ("Reticências quando abre um diálogo antes de agir", "Abrir sessão…", "Abrir sessão"),
    ("Só a primeira letra maiúscula", "Controle de acesso", "Controle De Acesso"),
    (
        "Termos de protocolo ficam como no fio",
        "Header, status, body, Content-Type",
        "Cabeçalho-Tipo-de-Conteúdo",
    ),
    (
        "Erro diz o que houve e o que fazer",
        "Porta 8888 em uso. Escolha outra em Configurações › Proxy.",
        "Falha ao iniciar!",
    ),
    ("Estado em minúsculas, uma palavra", "pausado, erro", "PAUSADO!!!"),
    ("Número e unidade separados por espaço", "184 ms · 12,4 kB", "184ms"),
    (
        "Caminho de menu com ›",
        "Configurações › Controle remoto",
        "Configurações -> Controle remoto",
    ),
    ("Botão só de ícone sempre tem dica", "tooltip “Limpar a sessão”", "ícone sem texto algum"),
    (
        "Sem exclamação, sem “por favor”, sem “ops”",
        "Nenhuma requisição ainda",
        "Ops! Nada por aqui :(",
    ),
]

RULES = [
    "Os estados são os do libadwaita, sem sobrescrever: hover e pressionado escurecem o "
    "preenchimento; peças sem borda ganham um véu translúcido (não há borda para escurecer, "
    "como o craft sugere por padrão).",
    "Hover é mais fraco que selecionado. Selecionar nunca muda o peso da fonte.",
    "O anel de foco (2 px, cor da marca a 50%) só aparece pelo teclado.",
    "Desabilitado é a peça inteira a 50% de opacidade; carregando mantém o tamanho e "
    "não aceita clique.",
    "No máximo uma ação principal por janela ou diálogo. Destrutiva só em confirmação "
    "e em Descartar.",
    "Sombra só no que flutua (menus, popovers, diálogos, toasts), e só as do libadwaita.",
    "Cor numa linha tem três lugares e três donos: fundo = marcação sua; faixa na borda = "
    "o app precisa de você ou a conexão falhou; pílula = o que o servidor respondeu. "
    "A seleção se soma ao fundo, não o apaga.",
]

# status, tom da pílula, faixa, marcação, método, host, caminho, tipo, tamanho, tempo


def label(text: str, *classes: str, **props: object) -> Gtk.Label:
    return Gtk.Label(label=text, xalign=0, css_classes=list(classes), **props)


def section(name: str, title: str, note: str) -> tuple[str, Gtk.Box]:
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, css_classes=["guide-section"])
    box.append(label(title, "title-2"))
    box.append(label(note, "dim-label", wrap=True))
    return name, box


def table(rows: list[list[Gtk.Widget]], column_spacing: int = 18) -> Gtk.Grid:
    grid = Gtk.Grid(column_spacing=column_spacing, row_spacing=6)
    for y, row in enumerate(rows):
        for x, widget in enumerate(row):
            widget.set_valign(Gtk.Align.CENTER)
            grid.attach(widget, x, y, 1, 1)
    return grid


def colours() -> tuple[str, Gtk.Box]:
    name, box = section(
        "1-cores",
        "Cores",
        "Papéis, não valores. O que o libadwaita já define é usado pelo nome dele; "
        "os nossos começam com --alf-. Nenhuma cor solta em tela ou código.",
    )
    rules = []
    for group, entries in COLOURS:
        box.append(label(group, "heading", margin_top=6))
        rows = []
        for token, source, job in entries:
            css_class = "sw" + token.replace("--", "-")
            rules.append(f".{css_class} {{ background-color: var({token}); }}")
            swatch = Gtk.Box(css_classes=["guide-swatch", css_class])
            rows.append([swatch, label(token, "monospace"), label(source, "dim-label"), label(job)])
        box.append(table(rows))
    add_css("\n".join(rules))
    return name, box


def type_and_measures() -> tuple[str, Gtk.Box]:
    name, box = section(
        "2-tipo-e-medidas",
        "Tipografia, espaço, raio, layout e movimento",
        "Fontes do sistema, nas classes do libadwaita. Espaço na base 6 do GNOME "
        "(não a base 4 que o craft usa por padrão).",
    )
    box.append(label("Tipografia", "heading"))
    box.append(
        table(
            [
                [
                    label(sample, cls),
                    label("." + cls, "monospace", "dim-label"),
                    label(job, "dim-label"),
                ]
                for cls, sample, job in TYPE
            ]
        )
    )
    box.append(label("Espaço", "heading", margin_top=12))
    rows = []
    for size, job in SPACE:
        ruler = Gtk.Box(css_classes=["guide-ruler"], halign=Gtk.Align.START)
        ruler.set_size_request(size, -1)
        rows.append([label(f"{size} px", "numeric"), ruler, label(job, "dim-label")])
    box.append(table(rows))
    box.append(label("Raio", "heading", margin_top=12))
    shapes = Gtk.Box(spacing=18)
    rules = []
    for index, (title, radius, job) in enumerate(RADIUS):
        rules.append(f".guide-radius-{index} {{ border-radius: {radius}; }}")
        column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        column.append(
            Gtk.Box(css_classes=["guide-shape", f"guide-radius-{index}"], halign=Gtk.Align.START)
        )
        column.append(label(title, "caption"))
        column.append(label(job, "caption", "dim-label"))
        shapes.append(column)
    add_css("\n".join(rules))
    box.append(shapes)
    box.append(label("Layout", "heading", margin_top=12))
    box.append(table([[label(what), label(value, "dim-label")] for what, value in LAYOUT]))
    box.append(label("Movimento", "heading", margin_top=12))
    for line in MOTION:
        box.append(label("• " + line, wrap=True))
    return name, box


def forced(widget: Gtk.Widget, flags: Gtk.StateFlags) -> Gtk.Widget:
    widget.set_state_flags(flags, False)
    return widget


def loading(classes: list[str], text: str) -> Gtk.Button:
    # O rótulo continua no Stack, invisível, para o botão manter a largura.
    stack = Gtk.Stack(hhomogeneous=True, vhomogeneous=True)
    stack.add_named(Gtk.Label(label=text), "label")
    stack.add_named(Adw.Spinner(), "spinner")
    stack.set_visible_child_name("spinner")
    return Gtk.Button(child=stack, css_classes=classes, can_target=False)


def list_row(text: str) -> tuple[Gtk.ListBox, Gtk.ListBoxRow]:
    listbox = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["navigation-sidebar"])
    row = Gtk.ListBoxRow(child=Gtk.Label(label=text, xalign=0))
    listbox.append(row)
    return listbox, row


def interaction() -> tuple[str, Gtk.Box]:
    name, box = section(
        "3-interacao",
        "Regras de interação",
        "Definidas uma vez; todo componente segue estas, nenhum inventa as suas. "
        "As peças abaixo são widgets reais com o estado forçado.",
    )
    hover, pressed = Gtk.StateFlags.PRELIGHT, Gtk.StateFlags.PRELIGHT | Gtk.StateFlags.ACTIVE
    focus = Gtk.StateFlags.FOCUSED | Gtk.StateFlags.FOCUS_VISIBLE | Gtk.StateFlags.FOCUS_WITHIN
    dash = lambda: label("—", "dim-label", halign=Gtk.Align.CENTER)  # noqa: E731
    header = [
        "",
        "Normal",
        "Hover",
        "Pressionado",
        "Foco (teclado)",
        "Desabilitado",
        "Carregando",
        "Selecionado",
    ]
    rows: list[list[Gtk.Widget]] = [[label(text, "caption", "dim-label") for text in header]]

    def buttons(title: str, text: str, classes: list[str], selectable: bool) -> None:
        make = (
            (lambda: Gtk.ToggleButton(label=text, css_classes=classes))
            if selectable
            else (lambda: Gtk.Button(label=text, css_classes=classes))
        )
        rows.append(
            [
                label(title),
                make(),
                forced(make(), hover),
                forced(make(), pressed),
                forced(make(), focus),
                Gtk.Button(label=text, css_classes=classes, sensitive=False),
                loading(classes, text),
                forced(make(), Gtk.StateFlags.CHECKED) if selectable else dash(),
            ]
        )

    buttons("Preenchida (botão, alternador)", "Gravar", [], True)
    buttons("Sem borda (botão plano, aba)", "Colunas", ["flat"], True)
    buttons("Ação principal", "Aplicar", ["suggested-action"], False)
    buttons("Destrutiva", "Descartar", ["destructive-action"], False)
    entry = lambda: Gtk.Entry(text="exemplo.com", width_chars=12)  # noqa: E731
    invalid = Gtk.Entry(text="exem plo", width_chars=12, css_classes=["error"])
    rows.append(
        [
            label("Campo de texto"),
            entry(),
            forced(entry(), hover),
            dash(),
            forced(entry(), focus),
            Gtk.Entry(text="exemplo.com", width_chars=12, sensitive=False),
            dash(),
            invalid,
        ]
    )
    cells: list[Gtk.Widget] = [label("Linha de lista")]
    for flags in (None, hover, pressed, focus, "disabled", "dash", Gtk.StateFlags.SELECTED):
        if flags == "dash":
            cells.append(dash())
            continue
        listbox, row = list_row("api.exemplo.com")
        if flags == "disabled":
            row.set_sensitive(False)
        elif flags is not None:
            forced(row, flags)
        cells.append(listbox)
    rows.append(cells)
    grid = table(rows, column_spacing=12)
    box.append(grid)
    box.append(
        label(
            "No campo, a última coluna mostra o estado inválido (.error).", "caption", "dim-label"
        )
    )
    for line in RULES:
        box.append(label("• " + line, wrap=True, max_width_chars=120))
    return name, box


def flow(
    index: int,
    status: str,
    method: str,
    host: str,
    path: str,
    content_type: str = "application/json",
    size: int = 0,
    duration_ms: int | None = None,
    paused: bool = False,
    color: str = "",
    notes: str = "",
) -> FlowRow:
    return FlowRow(
        id=str(index),
        method=method,
        host=host,
        path=path,
        status=status,
        content_type=content_type,
        size=size,
        started=1_700_000_000 + index * 0.37,
        duration_ms=duration_ms,
        intercepted=paused,
        matches=True,
        focused=False,
        color=color,
        notes=notes,
        session=1,
        extra=(),
    )


API, CDN = "https://api.exemplo.com", "https://cdn.exemplo.com"
LONG_PATH = "/v2/relatorios/exportacao-mensal-consolidada-de-todos-os-clientes-do-trimestre.csv"
EXAMPLES = [
    flow(0, "200", "GET", API, "/v2/pedidos?pagina=3", size=12_400, duration_ms=184),
    flow(1, "304", "GET", CDN, "/static/app.3f9c1b.js", "text/javascript", 0, 23),
    flow(2, "", "POST", API, "/v2/pedidos", paused=True, notes="conferir o corpo"),
    flow(
        3, "404", "GET", API, "/v2/clientes/9981/avatar.png", "image/png", 312, 41, color="amarelo"
    ),
    flow(
        4,
        "503",
        "POST",
        "https://pagamentos.exemplo.com",
        "/autorizar",
        size=98,
        duration_ms=30_012,
    ),
    flow(5, "erro", "GET", "https://telemetria.exemplo.net", "/collect", ""),
    flow(6, "", "GET", API, LONG_PATH, ""),
    flow(7, "200", "GET", API, "/v2/sessao", size=1_100, duration_ms=12, color="azul"),
    flow(8, "201", "POST", API, "/v2/pedidos/88213/itens", size=640, duration_ms=96),
]
# variante da linha → o que muda no FlowRow
VARIANTS = {
    "comum": {},
    "marcada": {"color": "amarelo"},
    "pausada": {"status": "", "paused": True},
    "falhou": {"status": "erro"},
}
STATES = ("normal", "hover", "foco (teclado)", "selecionada")


def component(name: str, title: str, rule: str) -> tuple[tuple[str, Gtk.Box], Gtk.Box]:
    """Seção de componente: legenda estreita à esquerda (a regra e o porquê), conteúdo ao lado."""
    outer = Gtk.Box(spacing=24, css_classes=["guide-section"])
    legend = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, valign=Gtk.Align.START)
    legend.set_size_request(280, -1)
    legend.append(label(title, "title-2", wrap=True))
    legend.append(label(rule, wrap=True, max_width_chars=38))
    content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, hexpand=True)
    outer.append(legend)
    outer.append(content)
    return (name, outer), content


def pill(row: FlowRow, text: str) -> Gtk.Label:
    classes = ["alf-pill", tone] if (tone := tone_of(row)) else ["alf-pill"]
    return Gtk.Label(label=text, css_classes=classes, halign=Gtk.Align.START)


def status_pill() -> tuple[str, Gtk.Box]:
    result, box = component(
        "4-pilula-de-status",
        "Pílula de status",
        "Mostra o que o servidor respondeu, na coluna Status.\n\n"
        "Só o que foge do esperado ganha cor: numa lista com centenas de 200, o olho precisa "
        "achar o 404 e o 503, não confirmar os acertos.\n\n"
        "Não é clicável e nunca é truncada. Não use para método, tipo de conteúdo ou "
        "contagens: com mais pílulas coloridas na linha, nenhuma se destaca.",
    )
    box.append(label("Estados de dado", "heading"))
    states = [
        ("Correu bem", ["200", "204", "301", "304"], {}, "1xx, 2xx e 3xx: neutra"),
        ("Em andamento", ["…"], {"status": ""}, "Ainda sem resposta; é o carregando da linha"),
        ("Pausada", ["pausado"], {"paused": True}, "Parou num breakpoint; espera por você"),
        ("O cliente errou", ["400", "404", "429"], {"status": "404"}, "4xx"),
        ("O servidor falhou", ["500", "503"], {"status": "503"}, "5xx"),
        ("A conexão falhou", ["erro"], {"status": "erro"}, "Recusada, DNS, TLS, tempo esgotado"),
    ]
    rows: list[list[Gtk.Widget]] = []
    for title, texts, changes, when in states:
        row = flow(0, **({"status": "200", "method": "GET", "host": API, "path": "/"} | changes))
        pills = Gtk.Box(spacing=6)
        for text in texts:
            pills.append(pill(row, text))
        rows.append([label(title), pills, label(when, "dim-label")])
    box.append(table(rows))
    box.append(
        label(
            "Sem hover, foco, pressionado ou desabilitado: a pílula só informa. Quem recebe "
            "esses estados é a linha em que ela está.",
            "caption",
            "dim-label",
            wrap=True,
        )
    )
    return result


def browser_with(rows: list[FlowRow], height: int, chrome: bool = True) -> FlowBrowser:
    """O navegador do app com `rows`; sem `chrome`, só a lista (sem filtro nem origens)."""
    browser = FlowBrowser(lambda: None, lambda _expression: None)
    browser.set_columns(("Início",) if chrome else ("Início", "Host"), (), lambda _hidden: None)
    for row in rows:
        browser.upsert(row)
    browser.get_first_child().set_visible(chrome)
    browser.split.set_show_sidebar(chrome)
    browser.set_size_request(880, height)
    return browser


def rows_of(widget: Gtk.Widget) -> list[Gtk.Widget]:
    found = [widget] if widget.get_css_name() == "row" else []
    child = widget.get_first_child()
    while child is not None:
        found += rows_of(child)
        child = child.get_next_sibling()
    return found


def request_row() -> tuple[str, Gtk.Box]:
    result, box = component(
        "5-linha-de-requisicao",
        "Linha de requisição",
        "Uma requisição na lista.\n\n"
        "Densa, para caber o máximo de tráfego na tela. A cor tem três lugares e três donos: "
        "o fundo é a marcação que você fez; a faixa na borda diz que o app espera por você "
        "(pausada) ou que a conexão falhou; a pílula diz o que o servidor respondeu. Assim "
        "nenhum sinal esconde o outro.\n\n"
        "A seleção se soma ao fundo, não o apaga. Números ficam à direita, com largura fixa; "
        "o tipo é secundário; o caminho trunca no fim.",
    )
    box.append(label("Exemplo", "heading"))
    box.append(Gtk.Frame(child=browser_with(EXAMPLES, 290, chrome=False), halign=Gtk.Align.START))
    box.append(label("Matriz de estados", "heading", margin_top=6))
    matrix_rows: list[FlowRow] = []
    for variant, changes in VARIANTS.items():
        for state in STATES:
            done = "status" not in changes
            fields = {"status": "200"} | changes
            matrix_rows.append(
                flow(
                    len(matrix_rows),
                    method="GET",
                    host=API,
                    path="/v2/pedidos",
                    size=640 if done else 0,
                    duration_ms=96 if done else None,
                    notes=f"{variant} · {state}",
                    **fields,
                )
            )
    matrix = browser_with(matrix_rows, 420, chrome=False)
    box.append(Gtk.Frame(child=matrix, halign=Gtk.Align.START))

    def force_states() -> bool:
        for index, row in enumerate(rows_of(matrix.list)):
            state = STATES[index % len(STATES)]
            if state == "hover":
                forced(row, Gtk.StateFlags.PRELIGHT)
            elif state.startswith("foco"):
                forced(row, Gtk.StateFlags.FOCUSED | Gtk.StateFlags.FOCUS_VISIBLE)
            elif state == "selecionada":
                matrix.selection.select_item(index, False)
        return GLib.SOURCE_REMOVE

    GLib.timeout_add(400, force_states)
    box.append(
        label(
            "Cada linha é uma combinação variante · estado (coluna Notas). Sem pressionado "
            "(o clique já seleciona), sem desabilitado (uma linha nunca fica indisponível) e "
            "sem carregando próprio (é a pílula “…”).",
            "caption",
            "dim-label",
            wrap=True,
            max_width_chars=110,
        )
    )
    return result


def origins() -> tuple[str, Gtk.Box]:
    result, box = component(
        "6-barra-de-origens",
        "Barra de origens",
        "Hosts e pastas da sessão, ao lado da lista. Escolher uma origem estreita a lista, "
        "que continua em ordem de chegada; \u201cTodas as origens\u201d volta ao todo.\n\n"
        "Cada linha mostra quantas requisições tem embaixo. A faixa é a mesma da lista e "
        "sobe pelas pastas: diz onde algo espera por você (pausada) ou onde a conexão falhou, "
        "sem você precisar abrir cada host.\n\n"
        "Só hosts e pastas: as requisições ficam na lista. Em janela estreita a barra recolhe "
        "e abre por cima.",
    )
    box.append(label("Exemplo: uma pasta escolhida", "heading"))
    browser = browser_with(EXAMPLES, 300)

    def choose() -> bool:
        browser.select("8")
        browser.reveal_origin()
        return GLib.SOURCE_REMOVE

    GLib.timeout_add(300, choose)
    box.append(Gtk.Frame(child=browser, halign=Gtk.Align.START))
    box.append(
        label(
            "Estados de dado: comum, com pastas (seta), com pausada embaixo (faixa na cor da "
            "marca), com falha de conexão (faixa de erro), escolhida. Hover, foco e seleção são "
            "os da linha de navegação do libadwaita (Regras de interação). Com a origem "
            "escolhida, a coluna Host some da lista: seria a mesma em toda linha.",
            "caption",
            "dim-label",
            wrap=True,
            max_width_chars=110,
        )
    )
    return result


def empty_states() -> tuple[str, Gtk.Box]:
    result, box = component(
        "7-estado-vazio",
        "Estado vazio",
        "Adw.StatusPage, uma peça só para todo \u201cnão há nada aqui\u201d: diz o que "
        "aconteceu e oferece a ação que resolve.\n\n"
        "No máximo uma ação principal. Sem ilustração própria: basta um ícone simbólico, o do "
        "app na sessão vazia e o do sistema nos outros. Uma falha é dita como falha, nunca "
        "como pausa.",
    )
    row = Gtk.Box(spacing=12)

    def card(title: str, widget: Gtk.Widget, width: int) -> None:
        column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        column.append(label(title, "heading"))
        widget.set_size_request(width, 540)
        column.append(Gtk.Frame(child=widget))
        row.append(column)

    def do_nothing() -> None:
        pass

    for title, recording in (("Sessão sem requisições", True), ("Gravação pausada", False)):
        state = EmptyState("127.0.0.1:8888", do_nothing, do_nothing, do_nothing, True)
        state.set_recording(recording)
        card(title, state, 400)
    filtered = browser_with(EXAMPLES[:2], 540)
    filtered.split.set_show_sidebar(False)
    GLib.timeout_add(300, lambda: filtered.search.set_text("graphql") or GLib.SOURCE_REMOVE)
    card("Filtro sem resultado", filtered, 400)
    box.append(row)
    return result


def timeline() -> tuple[str, Gtk.Box]:
    result, box = component(
        "8-grafico-de-tempo",
        "Gráfico de tempo",
        "Quando cada requisição começou e quanto durou, na aba Gráfico.\n\n"
        "As barras são neutras; cor só na requisição selecionada e nas que falharam, para "
        "que as duas saltem numa sessão longa.\n\n"
        "Só mostra; não tem estados de interação.",
    )
    box.append(label("Estados de dado: comum, selecionada, falhou", "heading"))
    chart = TimelineChart()
    rows = [row for row in EXAMPLES if row.duration_ms is not None]
    chart.set_rows(rows, current_id="0")
    chart.set_size_request(880, 22 * (len(rows) + 1))
    box.append(Gtk.Frame(child=chart, halign=Gtk.Align.START))
    box.append(
        label(
            "Pendência: aqui 4xx conta como falha (vermelho), enquanto na pílula é aviso. "
            "Fica para quando o gráfico for redesenhado.",
            "caption",
            "dim-label",
            wrap=True,
        )
    )
    return result


# peça, onde os estados estão desenhados, onde mora no código, situação
INDEX = [
    (
        "Pílula de status",
        "Guia › Pílula de status",
        "style.css .alf-pill · flows.py tone_of",
        "pronta",
    ),
    (
        "Linha de requisição",
        "Guia › Linha de requisição",
        "style.css row.alf-*, .alf-flows · flows.py row_classes",
        "pronta",
    ),
    (
        "Gráfico de tempo",
        "Guia › Gráfico de tempo",
        "chart.py",
        "cores por token; 4xx ainda conta como falha",
    ),
    (
        "Botão, alternador, campo, linha de lista",
        "Guia › Regras de interação",
        "libadwaita, sem estilo nosso",
        "usados como são",
    ),
    (
        "Formulário de configuração",
        "design/screens.py › configuracoes, item",
        "forms.py dataclass_form, ItemList",
        "pronto: linhas de preferência do libadwaita",
    ),
    ("Diálogo de perfis", "design/screens.py › perfis", "profiles_dialog.py", "pronto"),
    (
        "Indicador de breakpoint",
        "design/screens.py › padrao",
        "flows.py breakpoint_mark · engine.py FlowRow.breakpoint",
        "pronto: na lista e na barra de origens",
    ),
    (
        "Menu de contexto",
        "design/screens.py › menu-requisicao, menu-origem",
        "flows.py _watch_menu_click · window.py flow_menu, origin_menu",
        "pronto: menu do GTK, sem estilo nosso",
    ),
    ("Banner, toast, diálogo de alerta", "—", "libadwaita, sem estilo nosso", "usados como são"),
    (
        "Barra de origens",
        "Guia › Barra de origens",
        "style.css .alf-origins · flows.py Node, _origin_factory",
        "pronta",
    ),
    ("Estado vazio", "Guia › Estado vazio", "window.py EmptyState · flows.py no_match", "pronta"),
    (
        "Abas planas do detalhe",
        "design/screens.py › padrão",
        "style.css .alf-tabs · detail.py compact_tabs",
        "pronta",
    ),
    (
        "Alternador de ferramenta",
        "design/screens.py › padrão (cabeçalho)",
        "style.css .alf-tool · window.py, flows.py",
        "pronto: plano desligado, cor da marca ligado",
    ),
    (
        "Breakpoint por filtro",
        "design/screens.py › breakpoint",
        "window.py _build_breakpoints",
        "pronto: popover na seta do botão Breakpoints",
    ),
    (
        "Ficha de propriedades",
        "design/screens.py › padrão (Visão geral)",
        "detail.py PropertySheet",
        "pronta",
    ),
    (
        "Barra de pausada, contador de pausadas",
        "design/screens.py › pausada",
        "window.py paused_bar, paused_button",
        "prontas; peças do GTK e do libadwaita, sem estilo nosso",
    ),
    (
        "Explicação embutida",
        "design/screens.py › padrão (Visão geral)",
        "core/http_text.py STATUS_HINTS",
        "status pronto; cabeçalhos por desenhar",
    ),
    (
        "Ícone do app",
        "Guia › Estado vazio (simbólico)",
        "alfandega/ui/icons/hicolor · window.py use_app_icons",
        "pronto: carimbo, colorido e simbólico",
    ),
]


def index() -> tuple[str, Gtk.Box]:
    name, box = section(
        "10-indice",
        "Índice de componentes",
        "Uma linha por peça: onde os estados estão desenhados, onde mora no código e a situação.",
    )
    rows: list[list[Gtk.Widget]] = [
        [label(text, "caption", "dim-label") for text in ("Peça", "Estados", "Código", "Situação")]
    ]
    rows += [
        [
            label(piece),
            label(where, "dim-label"),
            label(code, "monospace"),
            label(status, "dim-label"),
        ]
        for piece, where, code, status in INDEX
    ]
    box.append(table(rows))
    return name, box


def writing() -> tuple[str, Gtk.Box]:
    name, box = section(
        "9-como-escrevemos",
        "Como escrevemos",
        "Português do Brasil, direto e técnico, no tom do README. Quem lê conhece HTTP.",
    )
    rows: list[list[Gtk.Widget]] = [
        [label(text, "caption", "dim-label") for text in ("Regra", "Assim", "Assim não")]
    ]
    rows += [[label(rule), label(good), label(bad, "dim-label")] for rule, good, bad in WRITING]
    box.append(table(rows))
    return name, box


def add_css(css: str) -> None:
    provider = Gtk.CssProvider()
    provider.load_from_string(css)
    Gtk.StyleContext.add_provider_for_display(
        Gdk.Display.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
    )


def shoot(
    window: Gtk.Window, sections: list[tuple[str, Gtk.Box]], folder: Path, scheme: str
) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for name, widget in sections:
        snapshot = Gtk.Snapshot()
        Gtk.WidgetPaintable.new(widget).snapshot(snapshot, widget.get_width(), widget.get_height())
        node = snapshot.to_node()
        if node is not None:
            window.get_renderer().render_texture(node, None).save_to_png(
                str(folder / f"{name}-{scheme}.png")
            )


def main() -> None:
    args = sys.argv[1:]
    shot = Path(args[args.index("--shot") + 1]) if "--shot" in args else None
    dark = "--dark" in args
    app = Adw.Application(application_id="io.github.alfandega.Guide")

    def activate(app: Adw.Application) -> None:
        if dark or "--light" in args:
            scheme = Adw.ColorScheme.FORCE_DARK if dark else Adw.ColorScheme.FORCE_LIGHT
            Adw.StyleManager.get_default().set_color_scheme(scheme)
        provider = Gtk.CssProvider()
        provider.load_from_path(str(STYLE_FILE))
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
        add_css(GUIDE_CSS)
        sections = [
            colours(),
            type_and_measures(),
            interaction(),
            status_pill(),
            request_row(),
            origins(),
            empty_states(),
            timeline(),
            writing(),
            index(),
        ]
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        for _name, widget in sections:
            page.append(widget)
        layout = Adw.ToolbarView(
            content=Gtk.ScrolledWindow(child=page, hscrollbar_policy=Gtk.PolicyType.AUTOMATIC)
        )
        title = Adw.WindowTitle(
            title="Alfândega · guia de design", subtitle="Fundações e componentes"
        )
        layout.add_top_bar(Adw.HeaderBar(title_widget=title))
        window = Adw.ApplicationWindow(
            application=app, content=layout, default_width=1240, default_height=900
        )
        window.present()
        if shot is not None:
            scheme = "escuro" if Adw.StyleManager.get_default().get_dark() else "claro"

            def capture() -> bool:
                shoot(window, sections, shot, scheme)
                app.quit()
                return GLib.SOURCE_REMOVE

            GLib.timeout_add(1200, capture)

    app.connect("activate", activate)
    app.run([])


if __name__ == "__main__":
    main()
