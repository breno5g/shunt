# DESIGN.md · Shunt

> Se este arquivo e o código discordarem, o código vale até a pessoa decidir. Anote o conflito em Perguntas em aberto.

## Produto
Proxy de depuração HTTP/HTTPS para Linux, sobre o mitmproxy, cobrindo o fluxo do Charles: gravar,
inspecionar, pausar, editar e reenviar. Usado no desktop, com teclado e mouse, em janela GTK4/libadwaita.
Tela mais usada: a janela principal, com a lista/árvore de requisições e o painel de detalhes.
Trabalho dela: achar uma requisição no meio de centenas e entender o que foi e voltou.

## Público e voz
Desenvolvedores que já conhecem HTTP e, muitas vezes, o Charles. Português (Brasil) como texto-fonte; inglês como tradução (segue a língua do sistema).
Texto direto e técnico, sem enfeite, no tom do README: "Limpar a sessão", "Liberar este endereço".
Termos de protocolo ficam como são (header, status, body não são traduzidos à força onde o código já usa o original).

## Clima
Palavras: calmo, nativo, com identidade própria.
Nunca como: o Charles ou um app Java antigo (cinza, ícones coloridos miúdos, barra lotada); um dashboard
SaaS genérico (cartões com sombra, gradientes, números grandes); um tema hacker/neon; um app Electron que
ignora o sistema (barra de título, fontes e controles próprios).

## Marca
Nada definido antes deste brief. O que existe no código: sete cores de marcação de linha
(`shunt/ui/app.py`, `HIGHLIGHT_HEX`) e as cores do gráfico de tempo (`shunt/ui/chart.py`);
o ícone do app é um genérico do sistema (`network-workgroup-symbolic`).
Sistema de design: `shunt/ui/style.css` (tokens e classes) sobre o libadwaita, que é a base.
O guia, desenhado com os widgets do próprio app, abre com `.venv/bin/python design/guide.py`.
As pranchas da janela principal, uma por estado, abrem com `.venv/bin/python design/screens.py`.
- Família: Graticule (o design system em `~/Development/projects/design-system`), desde 2026-12-08. Superfícies grafite (escuro) e papel (claro), não as do libadwaita.
- Cor de destaque: o gem jade da família, `#1fae78` no escuro e `#0b6e49` como texto no papel. A ação principal é tinta: quase branca no escuro, quase preta no papel. O jade fica para o que pede você (pausada) e para a gravação. Vale dentro do app mesmo que o usuário tenha outra cor de destaque no sistema.
- Ícone do app: o da família, um divisor de cabo desenhado em pontos (um cabo entra, dois saem, o desviado em jade), em `shunt/ui/icons/hicolor/` com o nome `io.github.shunt`; a fonte é o `app-icons.js` do design system.
- Fontes: as da família, que o app traz (`shunt/ui/fonts`, SIL OFL, registradas só para o processo em `typefaces.py`): Hanken Grotesk na interface, Newsreader nos títulos (classe `gt-display`). Mono só para o que veio do fio (detalhe, editores, comandos). Números ao vivo e contagens em pontos (`dots.py`).

## Referências
- Proxyman — pegar: status e método em pílulas legíveis de relance; barra lateral de origens (app/domínio); detalhe em abas claras (requisição/resposta, Header/Body/Query); lista limpa, com poucas colunas por padrão e host separado do caminho. Evitar: cara de macOS; barra de ferramentas cheia; muitas cores competindo na lista.
- Apps do GNOME Circle (Fractal, Apostrophe, Builder) — pegar: uma única cor de destaque própria; ícone de app no padrão GNOME; estados vazios cuidados; widgets padrão do libadwaita sem invenção. Evitar: espaço demais (poucas requisições por tela); funções frequentes escondidas em menus; simplicidade de app de uma tela só.
- HTTP Toolkit — pegar: faixa fina de cor por tipo/situação na borda da linha; identidade reconhecível de relance; explicações curtas embutidas (cabeçalho, código de status). Evitar: cara de app web/Electron; cor de marca saturada em áreas grandes; cartões grandes com muito preenchimento.

## Restrições
- Plataforma: Linux, GNOME/Wayland, GTK4 + libadwaita. Só desktop. Os tokens pedem GTK 4.16 / libadwaita 1.6 (variáveis CSS e color-mix); só testado em 4.22 / 1.9.
- Claro e escuro, seguindo o sistema.
- Um conjunto de ícones: os simbólicos do Adwaita. Ícone novo só no mesmo estilo.
- Widgets do libadwaita/GTK como base, repaginados por CSS; componentes próprios onde fazem diferença (pontos, régua de tempo, bancada), sem perder o comportamento do GNOME: janela, teclado e leitor de tela.
- Densidade: mais linhas por tela do que um app GNOME típico, sem voltar à barra lotada. Ações de uso frequente ficam visíveis.
- Cor carrega significado e é escassa: só o que foge do esperado ganha cor (pausado, 4xx, 5xx, erro). Método HTTP e respostas 1xx–3xx ficam neutros.
- Espaço no ritmo da família: 8 entre controles, 12 entre cards, 16 dentro de painéis e cards (escala 4, 8, 12, 16, 24, 32, 48).
- Alto contraste e "reduzir animações" do sistema são respeitados; contraste AA (assumido).
- Movimento: só as transições padrão do libadwaita (assumido).
- Sem ícone de bandeja; o estado fica nos botões do topo (já decidido no README).

## Registro de decisões
- 2026-11-18 — O design é feito direto no GTK: tokens em CSS do GTK, telas no próprio app, revisão por captura da janela real — nenhum adaptador do craft reproduz o libadwaita, e um mockup em HTML ou Figma teria de ser reimplementado. Os verbos do craft são mapeados à mão para o GTK.
- 2026-11-18 — Uma única cor de destaque própria; o resto neutro — pedido "calmo", e "muitas cores" e "marca gritante" estão na lista do que evitar.
- 2026-11-18 — Identidade por cor, ícone e detalhes, não por controles próprios — "nativo" e "nunca um app Electron fora do sistema".
- 2026-11-18 — Fundações aprovadas: o libadwaita é o guia de base e é usado pelos nomes dele; só o que é nosso vira token `--gt-*` — duas camadas de nomes para a mesma coisa derivam uma da outra.
- 2026-11-18 — A cor do app vence a cor de destaque do sistema, e os tokens ficam em `window > *` — no GTK `:root` é a própria janela, e o `gtk.css` do usuário (o do Manjaro define maia) redefine o destaque ali com prioridade maior que a do app.
- 2026-11-18 — Numa linha a cor tem três lugares e três donos: fundo = marcação manual; faixa na borda = pausada ou conexão falhou; pílula = o que o servidor respondeu — assim os três sinais convivem sem um esconder o outro. A faixa indica situação, não tipo de conteúdo: tipo pediria muitas cores.
- 2026-11-18 — A seleção das listas de requisição usa `--accent-color` em vez do padrão do libadwaita — com o padrão, a linha selecionada quase sumia no tema escuro. É a única sobrescrita de um estado do libadwaita.
- 2026-11-18 — A marcação e a faixa da linha são pintadas pelo conteúdo de cada célula, esticado até as bordas pelo CSS, e não pelo widget da linha — o GTK não entrega a linha ao factory, e alcançá-la pelo Python derrubava o app ao fechar uma sessão. A marcação é translúcida e se soma à seleção em vez de ser apagada por ela.
- 2026-11-18 — Diálogos em três larguras, 520 / 760 / 1000 px; o editor AMF passou de 900 para 1000.
- 2026-11-18 — Componentes prontos: pílula de status, linha de requisição, cores do gráfico de tempo. O índice fica na última seção do guia.
- 2026-11-18 — Navegador: a árvore de hosts e pastas virou uma barra lateral fixa ao lado da lista (opção A de três), no lugar das visões Estrutura e Sequência alternadas — é a única em que a origem e a ordem de chegada ficam visíveis juntas. A faixa sobe pelas pastas; com uma origem escolhida a coluna Host some.
- 2026-11-18 — Sem nada selecionado, o detalhe resume o que a lista mostra (origem ou sessão), em vez de um aviso "selecione uma requisição" — assim a aba Gráfico continua acessível e o espaço informa.
- 2026-11-18 — Detalhe em duas linhas: título da requisição com Reenviar, e abas compactas embaixo; os botões de uma requisição pausada ficam numa barra própria no rodapé do detalhe — numa linha só, as sete abas e os quatro botões pediam 970 px e cortavam o painel.
- 2026-11-18 — A aba WebSocket só aparece quando há mensagens.
- 2026-11-18 — Lista com menos colunas por padrão (Início e Notas escondidas), larguras iniciais fixas nas colunas curtas, tipo mostrado só pelo subtipo ("json") e host sem "https://" — para o Caminho receber a largura que sobra.
- 2026-11-18 — Limpar a sessão pede confirmação só quando há requisição pausada ou nota; sem desfazer — desfazer exigiria guardar no motor os flows removidos.
- 2026-11-18 — A lista acompanha o fim enquanto você está no fim dela; rolou para cima, para de seguir.
- 2026-11-18 — Contador "N pausadas" no cabeçalho, que leva à requisição que espera por você.
- 2026-11-18 — Rodapé: a linha de status só aparece quando há um problema; o caminho da CA saiu de lá (está no estado vazio e no menu).
- 2026-11-18 — Status HTTP vem com uma frase de explicação na Visão geral ("404 Not Found — o servidor não achou o recurso").
- 2026-11-18 — Três ajustes sobre peças do libadwaita, todos por densidade ou largura: seleção das listas, abas do detalhe sem largura mínima, linhas da barra de origens com 28 px.
- 2026-11-18 — Passe de refino para a janela não parecer um app simples: a Visão geral virou ficha de propriedades em vez de texto monoespaçado; as abas do detalhe ficaram planas (só a aberta tem fundo); os alternadores de ferramenta são planos quando desligados e na cor da marca quando ligados, para o estado ser lido de relance; a barra de abas de sessão some quando há uma sessão só; a busca ganhou um texto curto, com a sintaxe na dica.
- 2026-11-18 — O breakpoint por filtro saiu do rodapé e foi para um popover na seta ao lado do botão Breakpoints; a seta fica na cor da marca enquanto há um filtro valendo. O rodapé agora só existe quando há um problema a mostrar — uma caixa de texto de ponta a ponta no pé da janela era o que mais lembrava app antigo.
- 2026-11-18 — Diálogos: os formulários gerados das configurações passaram a usar as linhas de preferência do libadwaita (lista em caixa com interruptor, campo, número e seletor; listas editáveis com "Adicionar" no título do grupo). O exemplo de cada campo aparece enquanto ele está vazio; campos de senha ficam mascarados. Perfis ganhou grupos, estado vazio e avisos por toast.
- 2026-11-18 — O erro de um diálogo aparece no topo, logo abaixo do título, e a barra de páginas das Configurações rola — no pé, a mensagem ficava fora da área visível quando o diálogo era mais alto que a janela.
- 2026-11-18 — Diálogos só de leitura (log, conexões, endereços, comparação) não têm mais um botão "Fechar" em destaque: fecham pelo X ou por Esc.
- 2026-11-18 — Ícone do app: carimbo, escolhido entre três conceitos (carimbo, cancela, documento selado) — é o que continua legível a 16 px e o único que não parece o de outra categoria de app (a cancela vira pontinhos em tamanho pequeno; o documento selado lê como "arquivo verificado"). O simbólico aparece no estado vazio da primeira abertura.
- 2026-11-18 — Clique direito, como no Charles: numa requisição abre o mesmo menu do botão "⋮" (com Reenviar no topo) e a seleciona; numa origem abre só as ações de host (breakpoint, Map, foco, não gravar, SSL, bloquear), que passam a valer para a origem escolhida — as ações existiam, mas a um clique a mais e só para a requisição aberta.
- 2026-11-19 — Estado escondido à vista: cada requisição que um breakpoint ligado pausaria tem um indicador (ícone de pausa, na cor da marca) no início da linha, e a barra de origens mostra o mesmo ícone nos hosts e pastas com uma requisição assim. As regras de host do menu (breakpoint, foco, não gravar, não interceptar SSL, bloquear) mostram uma marca quando já existem para aquela URL ou host, e clicar de novo as remove.
- 2026-11-19 — Menus reorganizados: no clique direito, o mais usado no primeiro nível (Reenviar, Repetir, Breakpoint, Focar) e o resto em submenus (Este host, Mapear, Copiar, Salvar, Mais) — eram 27 itens num nível só. O menu principal segue o GNOME: sessão, configuração, sistema (Certificado raiz e Diagnóstico em submenus) e Atalhos de teclado. Novos atalhos: Ctrl+R reenviar, Ctrl+B breakpoint, Ctrl+K limpar, Ctrl+? atalhos.
- 2026-11-19 — Auditoria de acessibilidade (leitor de tela pela AT-SPI, teclado, contraste WCAG, alto contraste, texto a 150%). Corrigido: nomes para a busca, as listas e o botão de gravar; marcação colorida dita também em texto; Shift+F10 e a tecla Menu abrem o menu de contexto; Tab entra e sai das listas (as setas andam entre as linhas) e não para em cada valor da Visão geral; colunas medidas na fonte em uso, não em pixels.
- 2026-11-19 — Contraste: texto secundário em `.gt-secondary` (75%, 90% em alto contraste) em vez do `.dim-label` do libadwaita (55%), que ficava em 3,2:1 no tema claro; fundos das pílulas a 16%, das marcações a 24% e das ferramentas ligadas a 12%; faixas nas cores de texto (`--accent-color`, `--error-color`), porque o vermelho de fundo do tema escuro ficava abaixo de 3:1. O teste `tests/ui/test_contrast.py` recalcula tudo a partir do style.css.
- 2026-11-19 — i18n com o gettext da biblioteca padrão: o português é o texto-fonte e o inglês a primeira tradução (`po/en.po`); a língua é a do sistema. A função se chama `tr`, não `_`, porque o código usa `_` como variável descartável. Valores que ficam salvos (cores de destaque, "nenhuma", o perfil personalizado, os títulos das colunas escondidas) continuam no original e só são traduzidos ao aparecer. Os logs ficam em português, para suporte. Com isso, os quatro pedidos de 2026-11-18 (estado escondido à vista, menus, acessibilidade, i18n) estão feitos.
- 2026-12-08 — Renamed Alfândega → Shunt, as part of the Graticule app family (see ~/Development/projects/design-system/DESIGN.md).

- 2026-12-08 — Revisão da família (auditoria antiwebslop, aprovada pelo autor): gem jade nos dois temas e ação principal em tinta no escuro (`--accent-bg-color` `#f2f1ee`); o título do detalhe em Newsreader roman e na cor do texto, sem a palavra em itálico colorida (o tom já está na pílula). Substitui a decisão do título em palavras com itálico.
- 2026-12-08 — Jade só para pausado e gravação: as ferramentas ligadas (Throttle, Breakpoints, SSL, Só em foco) ficam em neutro preenchido, e o botão de gravar mantém o ponto em jade; a fase de espera da régua vai na cor cheia do texto. Substitui "na cor da marca quando ligados" (2026-11-18): com o jade em seis papéis, a pausada perdia o destaque.
- 2026-12-08 — Seleção das listas neutra (tom e borda na cor do texto) em vez de jade: somada a uma marcação amarela virava oliva, e a borda jade se confundia com a faixa de pausada. Substitui a sobrescrita da seleção de 2026-11-18.
- 2026-12-08 — Status 1xx–3xx em texto, sem caixa; a pílula fica para 4xx, 5xx, erro e pausada — quinze caixas cinza não diziam nada.
- 2026-12-08 — Coluna Tipo com subtipos longos encurtados (javascript → js, x-www-form-urlencoded → form, octet-stream → binary, plain → text), reservando a largura de "binary": o Caminho, que mais identifica uma requisição, ficava com a sobra mínima.
- 2026-12-08 — Visão geral: o Status mostra só código e frase ("404 Not Found"); a explicação fica no título do detalhe. Antes o status aparecia quatro vezes.
- 2026-12-08 — Num card estreito da bancada (abaixo de 470 sp), as abas do editor além de Bruto e Cabeçalhos vão para o menu "⋮"; empilhada, todas voltam. Antes a quarta aba aparecia cortada em "(".
- 2026-12-08 — Botões do estado vazio e o "Limpar filtro" sem o formato pill, no raio da família; os segundos do título do detalhe com o separador decimal da região, como os tamanhos. Ícones do app regenerados no gem jade.

## Perguntas em aberto
- Até onde vai o tema de alfândega nos textos: os rótulos seguem técnicos, ou "liberado/retido" entra em algum lugar? (assumido: seguem técnicos)
- Limite de gravação: quando as requisições mais antigas são descartadas, a lista não avisa. O motor não distingue esse corte de uma remoção comum.
- Controle remoto: uma sessão limpa por fora não gera aviso na janela (decidido: toast só para o que destrói). Falta o motor dizer quem pediu.
- Cliente que desiste de uma requisição pausada: o motor avisa? Não investigado.
- No tamanho mínimo da janela (900 × 560) a lista ganha rolagem horizontal e as abas do detalhe ficam cortadas (rolam). Vale esconder colunas automaticamente?
- Explicação embutida de cabeçalhos (só a de status foi feita).
- Corpo que não dá para exibir (binário, grande demais): não revisado nesta rodada.
- No gráfico de tempo, 4xx conta como falha (vermelho); na pílula é aviso. Qual vale?
- Tela de exportação do gráfico usa fundo branco fixo (`chart.py`): continua assim?
- Suportar libadwaita abaixo de 1.6 (Ubuntu 24.04 LTS)? Hoje não: as variáveis CSS não existem lá.
- 2026-12-08 — Repaginação na família Graticule, direção "A + C" (Console com a Bancada), escolhida entre quatro direções estruturais depois de o fluxo do Charles ser apontado como o que não pode mudar: os três painéis, a árvore de origens, o filtro acima da lista, as abas do detalhe e o breakpoint editado no detalhe ficam; mudam as superfícies, as fontes, a cor, e entram componentes próprios. Feita em fases; esta é a das fundações.
- 2026-12-08 — Fundações: tokens da família nos blocos `window.gt-dark` e `window.gt-light` (a janela segue o Adw.StyleManager: com o esquema forçado, o prefers-color-scheme do GTK não o acompanha); prefixo `gt-` no lugar de `alf-`; fontes da família no app; contagens das origens e o contador de pausadas em pontos.
- 2026-12-08 — Jade-texto no papel `#0c6e4c` em vez do `#0f7a54` da família, e fundo do tom de erro a 14%: sobre os tingidos de jade e de erro, no papel `#f6f4ef`, o contraste caía para 4,2 e 4,5:1 (`tests/ui/test_contrast.py`, que agora lê os tokens da família do style.css).

- 2026-12-08 — Detalhe: título em palavras ("Not *found*", a frase do protocolo com a última palavra em itálico no tom da requisição; "Pausada *antes de enviar*" num breakpoint), com tempo e tamanho em pontos e a explicação do status embaixo. As abas Requisição e Resposta viram uma só, Conteúdo: a bancada, com as duas mensagens lado a lado em cards (rótulo e resumo numa linha, as abas embaixo, as ferramentas do corpo num menu "⋮" para não espremer as abas).
- 2026-12-08 — Responsividade: o detalhe começa com 600 px e quem absorve o redimensionamento é a lista. Abaixo de 1280 px as origens recolhem, a coluna Tipo sai (sem mexer nas colunas que o usuário escolheu) e a bancada empilha; abaixo de 1000 px lista e detalhe viram páginas: clique, Enter ou o botão das pausadas abrem o detalhe, "‹ Requisições" volta.
- 2026-12-08 — Lista e origens: microbarra de tempo na coluna Tempo (log da duração, 3 a 40 px; acima de 1 s no tom de aviso); seleção com borda jade além do tom (as faixas de pausada e de erro continuam por cima); card da sessão no pé das origens (requisições, bytes recebidos, falhas, em pontos); faixa de uma linha acima da lista quando há uma pausada que não é a aberta, com Abrir e Continuar (que libera sem edição: sem abrir, não há o que aplicar). Botão de nova requisição no cabeçalho.
- 2026-12-08 — Visão geral em dois cards: Tempo, com a régua das fases (o motor agora as entrega como dados, `timeline`; conexão e TLS só entram se a conexão foi aberta para aquela requisição, e não reaproveitada), e Requisição, com as propriedades. As fases saíram do texto das propriedades, que fica com o total.
