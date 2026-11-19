# Alfândega

Proxy de depuração HTTP/HTTPS para Linux, com interface GTK4/libadwaita nativa
(Wayland) e o [mitmproxy](https://mitmproxy.org) como motor. Cobre o fluxo de
trabalho do Charles Proxy: gravar, inspecionar, pausar, editar e reenviar.

## Rodar

```bash
uv venv --python /usr/bin/python3 --system-site-packages .venv   # PyGObject vem do sistema
uv pip install --python .venv/bin/python mitmproxy
bin/alfandega                      # proxy em 127.0.0.1:8888
bin/alfandega --port 9090 --listen-host 0.0.0.0   # para o celular; libere o IP em Controle de acesso
```

Dependências do sistema: `python-gobject`, `gtk4`, `libadwaita`.

Sem janela (servidor, CI): `bin/alfandega --headless`. Nesse modo, e também com a
janela aberta, dá para controlar pelo navegador ou por script em
`http://control.alfandega/` **através do proxy**, depois de ligar em
Configurações › Controle remoto:

```bash
curl -x http://127.0.0.1:8888 http://control.alfandega/status
curl -x http://127.0.0.1:8888 -X POST -H 'X-Alfandega-Control: 1' \
     http://control.alfandega/tools/no-caching/enable
```

Para HTTPS, instale a CA uma vez e reinicie o navegador:

```bash
sudo trust anchor --store ~/.mitmproxy/mitmproxy-ca-cert.pem   # Arch/Manjaro/Fedora
```

Atalho no menu de aplicativos (opcional):

```bash
ln -s "$PWD/bin/alfandega" ~/.local/bin/alfandega
cp packaging/alfandega.desktop ~/.local/share/applications/
cp -r alfandega/ui/icons/hicolor ~/.local/share/icons/   # o ícone do app (colorido e simbólico)
```

## Sessões de outras ferramentas

`Abrir sessão…` aceita `.har`, o formato do mitmproxy, os do Charles (`.chlsj`,
`.chlsx`/`.xml`, `.trace`, `.chls`), `.saz` do Fiddler e capturas de pacotes (`.pcap`,
`.pcapng`). `Salvar sessão…` grava `.har`, `.csv` (resumo), os do Charles (`.chlsj`,
`.chlsx`, `.trace`, `.chls`) ou o formato do mitmproxy, conforme a extensão. Para ler ou
gravar o `.chls` nativo, aponte `CHARLES_BIN` para o executável do Charles: o Alfândega usa
o conversor dele (com uma pasta pessoal temporária, sem tocar no `~/.charles`).

Pela linha de comando:

```bash
bin/alfandega convert sessao.chlsj sessao.har      # qualquer formato de entrada → saída
bin/alfandega ssl export ca.pem                     # .pem/.crt, .cer/.der, ou .p12 com senha
bin/alfandega ssl export ca.p12 minha-senha
bin/alfandega --config outra.json --throttling sessao.har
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
LANGUAGE=pt_BR bin/alfandega
LANGUAGE=en bin/alfandega
```

Os textos ficam marcados no código com `tr()` (e `N_()` para valores salvos, como as cores
de destaque). Depois de mudar um texto, atualize o catálogo e a tradução:

```bash
xgettext --language=Python --keyword=tr --keyword=N_ --from-code=UTF-8 \
    -o po/alfandega.pot $(git ls-files 'alfandega/*.py')
msgmerge --update --no-fuzzy-matching po/en.po po/alfandega.pot   # traduza o que ficou vazio
msgfmt --check -o alfandega/locale/en/LC_MESSAGES/alfandega.mo po/en.po
```

`tests/test_i18n.py` falha se algum texto marcado ficar sem tradução. Para outra língua,
copie `po/en.po` para `po/<língua>.po`, traduza e compile em
`alfandega/locale/<língua>/LC_MESSAGES/alfandega.mo`.

## O que não existe aqui (de propósito)

- **Ícone na bandeja**: o GNOME não tem bandeja; o estado fica nos botões do topo.
- **Proxy do Windows/macOS/Firefox**: no lugar há "Usar como proxy do sistema (GNOME)".

## Onde fica cada coisa

| Pasta | Depende de | Conteúdo |
|---|---|---|
| `alfandega/core` | só a biblioteca padrão | localizações com curinga, configurações, texto HTTP editável |
| `alfandega/proxy` | mitmproxy | motor, ferramentas (Rewrite, Map, Throttle…), formatos de sessão |
| `alfandega/ui` | GTK4/libadwaita | janela, árvore/lista, painel de detalhes, formulários |
| `alfandega/observability.py` | biblioteca padrão | log em arquivo, erros não tratados, operações lentas |
| `alfandega/i18n.py`, `po/` | biblioteca padrão (gettext) | tradução da interface |
| `design/guide.py` | GTK4/libadwaita | guia de design: fundações e componentes (brief em `DESIGN.md`) |
| `design/screens.py`, `design/a11y.py` | GTK4/libadwaita, AT-SPI | pranchas da janela por estado; auditoria pelo leitor de tela |

Configuração: `~/.config/alfandega/config.json` (só o dono lê: guarda senhas de proxy e
de certificados). Log: `~/.local/state/alfandega/alfandega.log`
(os avisos e erros recentes também aparecem em Menu › Log de erros).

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
