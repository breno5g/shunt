<p align="center"><img src="shunt/ui/icons/hicolor/scalable/apps/io.github.shunt.svg" width="96" alt=""></p>

<h1 align="center">Shunt</h1>

<p align="center"><b>English</b> · <a href="README.pt-BR.md">Português</a></p>

<p align="center">An HTTP/HTTPS debugging proxy for Linux, native on GNOME.<br>
Record, inspect, pause, edit and resend requests, the way Charles Proxy does.</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/en/main-light.png">
    <img src="docs/screenshots/en/main-dark.png" alt="Shunt's window: the origins on the left, the request list in the middle and, on the right, the detail of a 404 with its timing ruler and properties.">
  </picture>
</p>

Shunt runs on [mitmproxy](https://mitmproxy.org) and has a GTK4/libadwaita interface made for
Wayland. If you come from Charles, you'll know your way around: three panes, the origins tree,
the filter above the list, the detail tabs and breakpoints edited right there. Without Java
dropping clicks on GNOME.

It's part of **Graticule**, a family of apps with one design system (the fonts, the jade, the
dot numerals and the owl come from there).

## What you can do

### Find the right request among hundreds

The list shows method, status, host, path, type, size and time, with a micro bar that gives away
what was slow. Colour goes only where something is off: a pill for 4xx, 5xx, errors and paused
requests; a stripe on the edge for what waits for you or failed. The origins on the left group by
host and folder, with a count for each, and the session card adds up requests, bytes and failures.
The filter takes free text and a short syntax (its tooltip shows it).

### See the request and the response side by side

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/en/bench-light.png">
  <img src="docs/screenshots/en/bench-dark.png" alt="The Contents tab: the request and the response in two cards side by side, with Raw and Headers tabs.">
</picture>

The **Contents** tab is a bench: both messages in cards, each with its raw text and editable tables
of headers, query, cookies and form fields. **View** shows JSON and XML as a tree, images, and
decoded AMF and Protobuf bodies; **Overview** has the timing ruler (sending, connection, TLS,
waiting, receiving) and the properties; **Chart** lays the session on a timeline.

### Pause, edit and carry on

<img src="docs/screenshots/en/paused.png" alt="A request paused by a breakpoint: its text ready to edit and, at the bottom, Discard, Without edits and Continue.">

A breakpoint (by URL, by host or by filter) holds a request before it leaves, or a response
before it comes back. Edit the text or the tables, then pick: **Continue** with your edits,
**Without edits**, or **Discard**. A strip above the list tells you when a paused request isn't
the one you have open, and every row a breakpoint would stop already shows the pause icon.

You can also **Resend** (Ctrl+R), repeat N times, and build a new request from scratch.

### Charles's tools

<img src="docs/screenshots/en/settings.png" alt="Settings, one page per tool: Proxy, SSL, Recording, Breakpoints, Map Remote, Map Local, Rewrite and more.">

Throttle, Map Remote, Map Local, Rewrite, Block List, Allow List, No Caching, Block Cookies,
DNS Spoofing, Mirror, Client Process, Auto Save, focus and highlights, Protobuf and remote
control, behaving like Charles: `tests/differential` runs the real Charles and compares case by
case. The ones you use most (Throttle, Breakpoints, SSL) sit at the top of the window, one click
away.

### Get started without a manual

<img src="docs/screenshots/en/first-run.png" alt="The first run: the owl, the proxy's address and three buttons: copy the address, copy the certificate command, and use as the system proxy.">

The first run tells you the proxy's address and offers what's missing: copy the address, copy the
command that installs the certificate, and make Shunt the system proxy on GNOME.

## Install and run

```bash
uv venv --python /usr/bin/python3 --system-site-packages .venv   # PyGObject comes from the system
uv pip install --python .venv/bin/python mitmproxy
bin/shunt                      # proxy on 127.0.0.1:8888
bin/shunt --port 9090 --listen-host 0.0.0.0   # for a phone; allow its IP in Access control
```

System dependencies: `python-gobject`, `gtk4`, `libadwaita`.

Without a window (server, CI): `bin/shunt --headless`. In that mode, and with the window open
too, you can drive it from a browser or a script at `http://control.shunt/` **through the
proxy**, once Settings › Remote control is on:

```bash
curl -x http://127.0.0.1:8888 http://control.shunt/status
curl -x http://127.0.0.1:8888 -X POST -H 'X-Shunt-Control: 1' \
     http://control.shunt/tools/no-caching/enable
```

For HTTPS, install the CA once and restart the browser:

```bash
sudo trust anchor --store ~/.mitmproxy/mitmproxy-ca-cert.pem   # Arch/Manjaro/Fedora
```

A launcher in the applications menu (optional):

```bash
ln -s "$PWD/bin/shunt" ~/.local/bin/shunt
cp packaging/shunt.desktop ~/.local/share/applications/
cp -r shunt/ui/icons/hicolor ~/.local/share/icons/   # the app icon (colour and symbolic)
```

## Sessions from other tools

**Open session…** reads `.har`, mitmproxy's format, Charles's (`.chlsj`, `.chlsx`/`.xml`,
`.trace`, `.chls`), Fiddler's `.saz` and packet captures (`.pcap`, `.pcapng`). **Save session…**
writes `.har`, `.csv` (a summary), Charles's (`.chlsj`, `.chlsx`, `.trace`, `.chls`) or mitmproxy's
format, by extension. To read or write Charles's native `.chls`, point `CHARLES_BIN` at the
Charles executable: Shunt uses its converter (with a temporary home folder, leaving `~/.charles`
alone).

From the command line:

```bash
bin/shunt convert session.chlsj session.har    # any input format → output
bin/shunt ssl export ca.pem                     # .pem/.crt, .cer/.der, or .p12 with a password
bin/shunt ssl export ca.p12 my-password
bin/shunt --config other.json --throttling session.har
```

## Network

- **External proxies** (Settings › Proxy): one for HTTP, one for HTTPS and a SOCKS5 one for
  traffic that isn't HTTP (port forwarding), with Basic or NTLM (optional domain) and a bypass
  list that applies to HTTPS too.
- **Throttle**: bandwidth, utilisation, latency, MTU, reliability and stability, as in Charles;
  bytes arrive in packets at the bandwidth's pace (a download progresses bit by bit). Ready-made
  profiles with Charles's names, and your own.
- **Certificates**: client certificates per host (PKCS#12 or PEM, with a password) and your own
  server certificates per host, in place of the ones the proxy generates.

## Languages

The interface follows the system's language: Portuguese (the source text) or English. To pick
another, set `LANGUAGE`:

```bash
LANGUAGE=pt_BR bin/shunt
LANGUAGE=en bin/shunt
```

Texts are marked in the code with `tr()` (and `N_()` for saved values, such as the highlight
colours). After changing a text, update the catalogue and the translation:

```bash
xgettext --language=Python --keyword=tr --keyword=N_ --from-code=UTF-8 \
    -o po/shunt.pot $(git ls-files 'shunt/*.py')
msgmerge --update --no-fuzzy-matching po/en.po po/shunt.pot   # translate what's left empty
msgfmt --check -o shunt/locale/en/LC_MESSAGES/shunt.mo po/en.po
```

`tests/test_i18n.py` fails if a marked text has no translation. For another language, copy
`po/en.po` to `po/<language>.po`, translate it and compile it to
`shunt/locale/<language>/LC_MESSAGES/shunt.mo`.

## Left out on purpose

- **A tray icon**: GNOME has no tray; the state lives in the buttons at the top.
- **Windows/macOS/Firefox proxy settings**: instead there's "Use as system proxy (GNOME)".

## Where things are

| Folder | Depends on | Holds |
|---|---|---|
| `shunt/core` | the standard library only | wildcard locations, settings, editable HTTP text |
| `shunt/proxy` | mitmproxy | the engine, the tools (Rewrite, Map, Throttle…), session formats |
| `shunt/ui` | GTK4/libadwaita | the window, tree and list, detail pane, forms |
| `shunt/observability.py` | the standard library | file log, unhandled errors, slow operations |
| `shunt/i18n.py`, `po/` | the standard library (gettext) | the interface's translation |
| `design/guide.py` | GTK4/libadwaita | the design guide: foundations and components (brief in `DESIGN.md`) |
| `design/screens.py`, `design/a11y.py` | GTK4/libadwaita, AT-SPI | boards of the window by state; a screen reader audit |

Settings: `~/.config/shunt/config.json` (readable by its owner only: it keeps proxy and
certificate passwords). Log: `~/.local/state/shunt/shunt.log` (recent warnings and errors also
show in Menu › Error log). On the first run with the new name, the `alfandega` config, cache and
log folders move to `shunt`, if the new ones don't exist yet.

## Verify

```bash
.venv/bin/ruff format --check . && .venv/bin/ruff check .
.venv/bin/pyright
.venv/bin/python -m pytest -q          # core, proxy and end to end
.venv/bin/python -m pytest -q -m gui   # opens the real window for a few seconds

# Compares tool by tool with the real Charles (headless). Use a COPY of ~/.charles.config;
# the original and ~/.charles are left alone.
CHARLES_BIN=/path/to/charles/bin/charles CHARLES_BASE_CONFIG=/tmp/copy.config \
  .venv/bin/python -m pytest -q tests/differential -m charles
```

## Name

Until 2026-12-08, Shunt was called Alfândega.
