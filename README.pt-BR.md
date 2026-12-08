<p align="center"><img src="shunt/ui/icons/hicolor/scalable/apps/io.github.shunt.svg" width="96" alt=""></p>

<h1 align="center">Shunt</h1>

<p align="center"><a href="README.md">English</a> · <b>Português</b></p>

<p align="center">Proxy de depuração HTTP/HTTPS para Linux, nativo no GNOME.<br>
Grave, inspecione, pause, edite e reenvie requisições, no fluxo do Charles Proxy.</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/pt-BR/main-light.png">
    <img src="docs/screenshots/pt-BR/main-dark.png" alt="A janela do Shunt: as origens à esquerda, a lista de requisições no meio e, à direita, o detalhe de um 404 com a régua de tempo e as propriedades.">
  </picture>
</p>

O Shunt usa o [mitmproxy](https://mitmproxy.org) como motor e uma interface GTK4/libadwaita
feita para o Wayland. Quem vem do Charles reconhece tudo: os três painéis, a árvore de
origens, o filtro acima da lista, as abas do detalhe e o breakpoint editado ali mesmo. Só
que sem o Java travando cliques no GNOME.

Faz parte da **Graticule**, a família de apps com um design system só (as fontes, o jade, os
números em pontos e a coruja vêm de lá).

## O que dá para fazer

### Achar a requisição certa no meio de centenas

A lista mostra método, status, host, caminho, tipo, tamanho e tempo, com uma microbarra
que denuncia o que demorou. Cor só no que foge do esperado: pílula para 4xx, 5xx, erro e
pausada; faixa na borda para o que espera por você ou falhou. As origens, à esquerda, agrupam
por host e pasta, com a contagem de cada uma, e o card da sessão soma requisições, bytes e
falhas. O filtro aceita texto livre e uma sintaxe curta (a dica mostra qual).

### Ver a requisição e a resposta lado a lado

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/pt-BR/bench-light.png">
  <img src="docs/screenshots/pt-BR/bench-dark.png" alt="A aba Conteúdo: a requisição e a resposta em dois cards lado a lado, com as abas Bruto e Cabeçalhos.">
</picture>

A aba **Conteúdo** é uma bancada: as duas mensagens em cards, cada uma com o texto bruto e
tabelas editáveis de cabeçalhos, query, cookies e formulário. **Visualização** mostra JSON e
XML como árvore, imagens, e corpos AMF e Protobuf decodificados; **Visão geral** traz a régua de tempo (envio,
conexão, TLS, espera, recebimento) e as propriedades; **Gráfico** põe a sessão numa linha do
tempo.

### Pausar, editar e seguir

<img src="docs/screenshots/pt-BR/paused.png" alt="Uma requisição pausada por um breakpoint: o texto da requisição editável e, no rodapé, Descartar, Sem editar e Continuar.">

Um breakpoint (por URL, por host ou por filtro) segura a requisição antes de ela sair, ou a
resposta antes de voltar. Edite o texto ou as tabelas e escolha: **Continuar** com as
edições, **Sem editar** ou **Descartar**. Uma faixa acima da lista avisa quando há uma pausada
que não é a aberta, e cada linha que um breakpoint pararia já mostra o ícone de pausa.

Também dá para **reenviar** (Ctrl+R), repetir N vezes e montar uma requisição nova do zero.

### As ferramentas do Charles

<img src="docs/screenshots/pt-BR/settings.png" alt="As configurações, com uma página por ferramenta: Proxy, SSL, Gravação, Breakpoints, Map Remote, Map Local, Rewrite e outras.">

Throttle, Map Remote, Map Local, Rewrite, Block List, Allow List, No Caching, Block Cookies,
DNS Spoofing, Mirror, Client Process, Auto Save, foco e destaques, Protobuf e controle remoto,
com o comportamento do Charles: `tests/differential` roda o Charles de verdade e compara caso a
caso. As mais usadas (Throttle, Breakpoints, SSL) ficam no topo da janela, a um clique.

### Começar sem ler manual

<img src="docs/screenshots/pt-BR/first-run.png" alt="A primeira abertura: a coruja, o endereço do proxy e três botões: copiar o endereço, copiar o comando do certificado e usar como proxy do sistema.">

A primeira abertura diz o endereço do proxy e oferece o que falta: copiar o endereço, copiar o
comando que instala o certificado e virar o proxy do sistema no GNOME.

## Instalar e rodar

```bash
uv venv --python /usr/bin/python3 --system-site-packages .venv   # PyGObject vem do sistema
uv pip install --python .venv/bin/python mitmproxy
bin/shunt                      # proxy em 127.0.0.1:8888
bin/shunt --port 9090 --listen-host 0.0.0.0   # para o celular; libere o IP em Controle de acesso
```

Dependências do sistema: `python-gobject`, `gtk4`, `libadwaita`.

Sem janela (servidor, CI): `bin/shunt --headless`. Nesse modo, e também com a
janela aberta, dá para controlar pelo navegador ou por script em
`http://control.shunt/` **através do proxy**, depois de ligar em
Configurações › Controle remoto:

```bash
curl -x http://127.0.0.1:8888 http://control.shunt/status
curl -x http://127.0.0.1:8888 -X POST -H 'X-Shunt-Control: 1' \
     http://control.shunt/tools/no-caching/enable
```

Para HTTPS, instale a CA uma vez e reinicie o navegador:

```bash
sudo trust anchor --store ~/.mitmproxy/mitmproxy-ca-cert.pem   # Arch/Manjaro/Fedora
```

Atalho no menu de aplicativos (opcional):

```bash
ln -s "$PWD/bin/shunt" ~/.local/bin/shunt
cp packaging/shunt.desktop ~/.local/share/applications/
cp -r shunt/ui/icons/hicolor ~/.local/share/icons/   # o ícone do app (colorido e simbólico)
```

## Sessões de outras ferramentas

`Abrir sessão…` aceita `.har`, o formato do mitmproxy, os do Charles (`.chlsj`,
`.chlsx`/`.xml`, `.trace`, `.chls`), `.saz` do Fiddler e capturas de pacotes (`.pcap`,
`.pcapng`). `Salvar sessão…` grava `.har`, `.csv` (resumo), os do Charles (`.chlsj`,
`.chlsx`, `.trace`, `.chls`) ou o formato do mitmproxy, conforme a extensão. Para ler ou
gravar o `.chls` nativo, aponte `CHARLES_BIN` para o executável do Charles: o Shunt usa
o conversor dele (com uma pasta pessoal temporária, sem tocar no `~/.charles`).

Pela linha de comando:

```bash
bin/shunt convert sessao.chlsj sessao.har      # qualquer formato de entrada → saída
bin/shunt ssl export ca.pem                     # .pem/.crt, .cer/.der, ou .p12 com senha
bin/shunt ssl export ca.p12 minha-senha
bin/shunt --config outra.json --throttling sessao.har
```

## Rede

- **Proxies externos** (Configurações › Proxy): um para HTTP, um para HTTPS e um SOCKS5
  para o tráfego que não é HTTP (encaminhamento de portas), com Basic ou NTLM (domínio
  opcional) e lista de exceções que vale também para HTTPS.
- **Throttle**: banda, utilização, latência, MTU, confiabilidade e estabilidade, como no
  Charles; os bytes são entregues em pacotes no ritmo da banda (o download progride aos
  poucos). Perfis prontos com os nomes do Charles e perfis seus.
- **Certificados**: de cliente por host (PKCS#12 ou PEM, com senha) e de servidor próprios
  por host, no lugar dos gerados pelo proxy.

## Línguas

A interface segue a língua do sistema: português (o texto-fonte) ou inglês. Para escolher
outra, use `LANGUAGE`:

```bash
LANGUAGE=pt_BR bin/shunt
LANGUAGE=en bin/shunt
```

Os textos ficam marcados no código com `tr()` (e `N_()` para valores salvos, como as cores
de destaque). Depois de mudar um texto, atualize o catálogo e a tradução:

```bash
xgettext --language=Python --keyword=tr --keyword=N_ --from-code=UTF-8 \
    -o po/shunt.pot $(git ls-files 'shunt/*.py')
msgmerge --update --no-fuzzy-matching po/en.po po/shunt.pot   # traduza o que ficou vazio
msgfmt --check -o shunt/locale/en/LC_MESSAGES/shunt.mo po/en.po
```

`tests/test_i18n.py` falha se algum texto marcado ficar sem tradução. Para outra língua,
copie `po/en.po` para `po/<língua>.po`, traduza e compile em
`shunt/locale/<língua>/LC_MESSAGES/shunt.mo`.

## O que não existe aqui (de propósito)

- **Ícone na bandeja**: o GNOME não tem bandeja; o estado fica nos botões do topo.
- **Proxy do Windows/macOS/Firefox**: no lugar há "Usar como proxy do sistema (GNOME)".

## Onde fica cada coisa

| Pasta | Depende de | Conteúdo |
|---|---|---|
| `shunt/core` | só a biblioteca padrão | localizações com curinga, configurações, texto HTTP editável |
| `shunt/proxy` | mitmproxy | motor, ferramentas (Rewrite, Map, Throttle…), formatos de sessão |
| `shunt/ui` | GTK4/libadwaita | janela, árvore/lista, painel de detalhes, formulários |
| `shunt/observability.py` | biblioteca padrão | log em arquivo, erros não tratados, operações lentas |
| `shunt/i18n.py`, `po/` | biblioteca padrão (gettext) | tradução da interface |
| `design/guide.py` | GTK4/libadwaita | guia de design: fundações e componentes (brief em `DESIGN.md`) |
| `design/screens.py`, `design/a11y.py` | GTK4/libadwaita, AT-SPI | pranchas da janela por estado; auditoria pelo leitor de tela |

Configuração: `~/.config/shunt/config.json` (só o dono lê: guarda senhas de proxy e
de certificados). Log: `~/.local/state/shunt/shunt.log`
(os avisos e erros recentes também aparecem em Menu › Log de erros).
Na primeira abertura com o nome novo, as pastas `alfandega` de configuração, cache e
log são movidas para `shunt`, se a nova ainda não existir.

## Verificar

```bash
.venv/bin/ruff format --check . && .venv/bin/ruff check .
.venv/bin/pyright
.venv/bin/python -m pytest -q          # núcleo, proxy e ponta a ponta
.venv/bin/python -m pytest -q -m gui   # abre a janela real por alguns segundos

# Compara ferramenta por ferramenta com o Charles de verdade (sem interface). Use uma
# CÓPIA do ~/.charles.config; o original e o ~/.charles não são tocados.
CHARLES_BIN=/caminho/charles/bin/charles CHARLES_BASE_CONFIG=/tmp/copia.config \
  .venv/bin/python -m pytest -q tests/differential -m charles
```

## Nome

Até 2026-12-08 o Shunt se chamava Alfândega.
