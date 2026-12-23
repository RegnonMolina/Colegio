# Changelog — Script Supremo de Manutenção

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/).

## [Não lançado] - GUI repaginada

### Layout por tarefas na GUI (protótipo aprovado)
- **Barra superior** (Grafite nos dois temas): marca, busca global (Ctrl+F), indicação de administrador com o nome do computador, botão de tema (percorre Automático, Claro e Escuro e mostra o modo atual; Alto contraste só em Personalizar) e Personalizar.
- **Rotinas completas** em cartões (os de `Get-GuiRotinas`, em ordem alfabética) com selo Pronta/Na fila e botão para adicionar à fila; a última execução e o resultado continuam no cartão.
- **Catálogo de ações:** categorias em chips com contagem (substituem a lista lateral; mesma lógica de filtro) e linhas com título, categoria, selo Destrutiva e botão Adicionar/Tirar da fila. O mecanismo de marcação é o mesmo (a marca é a fila).
- **Coluna lateral fixa "Fila de execução":** itens numerados com remover, Limpar, detalhe e parâmetros da ação selecionada (esteja ou não na fila, como antes do redesenho), "Ver comando equivalente", aviso de ação destrutiva e Executar, que fica vermelho (estilo `BotaoPerigoso`) quando há destrutiva. A confirmação, o worker em runspace, os parâmetros e o resultado por ação não mudaram. Durante a execução o painel mostra a fila que está rodando e trava remover, Limpar, Adicionar e Tirar da fila e Executar; ao terminar volta à fila efetiva.
- **"Andamento e log" recolhível:** barra de progresso e status sempre visíveis; log colorido por nível (erro, aviso, sucesso), com o filtro por nível, Copiar e Exportar. O log abre recolhido em janela baixa (menos de 760 px de altura). A tela mostra as linhas mais recentes do filtro, entre cerca de 900 e 1000 (o corte é por parágrafo de até 100 linhas), com aviso; o arquivo de log, o Copiar e o Exportar .txt continuam completos.
- Janela redimensionável, mínimo 1000 x 560 (a altura salva também respeita 560 e a área de trabalho), sem rolagem horizontal. Na coluna lateral a fila tem no mínimo 310 px, com rolagem interna na lista e no detalhe; se fila e log abertos não couberem, a coluna rola por dentro (Executar, status e barra de progresso ficam no topo, visíveis).
- **Enter e busca:** Enter na busca ou na lista de ações e Ctrl+Enter aplicam antes a busca pendente; sem ação marcada ou selecionada na lista filtrada nada é executado. Enter em chip de categoria ou solto na janela não executa. Copiar copia todas as linhas do filtro (como Exportar), não só as 1000 da tela.
- **Decisão de produto 1 (fila independente do filtro):** a fila executa todas as ações marcadas, também as que o filtro de busca ou categoria esconde no momento (antes só rodavam as marcadas visíveis); o painel da fila mostra todas elas. Executar sem nada marcado continua rodando a ação selecionada.
- **Decisão de produto 2 (sem separadores arrastáveis):** os GridSplitters da coluna lateral saíram, como no protótipo aprovado; as alturas da fila e do log se ajustam sozinhas à janela.
- **Desempenho:** a busca espera 200 ms depois da última tecla e marcar ou tirar da fila atualiza selo e botão do cartão no lugar (antes remontava os cartões e a lista inteira a cada tecla e a cada clique); a lista de ações tem rolagem própria e virtualizada; o conjunto de ações ocultas é calculado uma vez por mudança de preferências; o log monta um documento novo de uma vez, com um Run por sequência de linhas do mesmo nível.
- **Correção de dia:** a lista suspensa (filtro do log, opções de parâmetros e Personalizar) ficava com texto claro sobre fundo branco no tema escuro; ganhou modelo próprio com os tokens.
- Provado: parser, PSScriptAnalyzer e anti-fantasma; janela montada com o catálogo real em Claro, Escuro e Alto contraste (1280 x 800, 1000 x 640 e 1000 x 560, com o log aberto e recolhido); Enter com busca pendente, Enter em chip e clique de cartão até uma ação no fim da lista testados na janela real (catálogo de mentira para o Enter); fila executada de verdade no worker (sucesso, aviso e falha), com a confirmação cancelada e confirmada. Não testado em máquina do colégio com administrador e ações reais.

- **Mudanças de texto da interface (sem registro antes):** atalho da barra de dicas agora "Ctrl+F buscar | Ctrl+Enter executar | Esc fechar" (Enter continua executando na busca e na lista de ações); botões "Marcar todas" e "Desmarcar todas" viraram "Adicionar visíveis" e "Tirar visíveis"; o contador "N marcadas" virou "N na fila"; "Adicionar" e "Tirar da fila" nas linhas, "Adicionar à fila" e "Tirar da fila" nos cartões, com dicas novas (ação oculta em Personalizar, fila travada na execução); botão de tema "Tema: Automático|Claro|Escuro"; "Recolher/Expandir" no log; o selo "Sem registro" dos cartões saiu (sem execução anterior aparece "Nunca executada"); selo "Pronta" ou "Na fila" nos cartões.
- **Fechar com execução ativa** (X, Esc ou Alt+F4) pede confirmação ("Fechar e interromper"); recusar mantém a janela e a execução. Confirmar pede à ação que pare (Stop assíncrono), sem prometer parada imediata: programas externos que a ação inicia e aguarda com `Start-Process -Wait` (DISM, cleanmgr, OneDrive) podem continuar até terminarem sozinhos, e um diálogo de resposta pendente do worker precisa ser fechado (enquanto estiver aberto, o processo do PowerShell continua vivo). Os resultados (✓ ✗) da execução anterior são zerados ao iniciar a próxima. Catálogo vazio abre a janela com mensagem. Busca e chips tratam `Desc` e `Cat` nulos e agrupam categorias sem diferenciar maiúsculas. Itens da lista e chips têm nome para leitores de tela ("Todas, 89 ações"; título da ação, com ", Destrutiva"). MinWidth e MinHeight passam a ser definidos em código, limitados à área de trabalho (`Min(1000, largura útil)` e `Min(560, altura útil)`). Log em rajadas: cada rajada entra em parágrafos de até 100 linhas e os antigos saem do começo, um parágrafo por vez (custo proporcional à rajada); fechar a janela com ação em andamento para a ação de forma assíncrona, não reentra no diálogo de confirmação e não fecha por baixo de uma janela filha aberta; ação sem título aparece como "(sem título)"; a fila só é remontada quando itens, resultados, execução ou tema mudam.
- **Pendências conhecidas:** (1) a saída de `Out-Host` do SFC e do DISM não aparece no log da GUI (`MaintenanceColegio.ps1` por volta das linhas 5517, 5541, 5565, 5573, 5636 e 5664); só se resolve no script principal, decisão do dono; (1b) um worker interrompido não é descartado até o processo terminar: cada ciclo de "Fechar e interromper" na mesma sessão do PowerShell acumula cerca de 1 a 2 threads e 10 a 20 MB, e a thread do worker é de primeiro plano (um diálogo aberto nela segura o `pwsh`); (2) o primeiro Executar congela a janela por cerca de 0,8 s (criação do runspace de fundo); (3) em janela muito baixa (por exemplo 910 x 485, equivalente a 1366 x 768 a 150%) o texto de status do log fica abaixo da dobra da coluna lateral e exige rolagem.

### Refatoração interna sem mudança de comportamento
- Registro único de ações (`Get-SupremoAcoes`), orquestradores como listas de etapas (`Get-SupremoSequencia`), menus de texto por `Show-MenuSupremo`, caminhos e níveis de log centralizados, texto do perfil em `Get-PerfilSupremoTexto`, runspaces da GUI por `New-GuiSessionState`.
- Código morto removido (sem chamadores em nenhum dos dois arquivos, README ou workflow): `Suspend-Script`, `Test-RequiredFunctions`, `Show-PersonalizationMenu`, `Show-UtilitiesMenu`, `Show-WindowsFeaturesMenu`, `Restart-ComputerConfirmation`, `Stop-ComputerConfirmation`, `Grant-TrackProgress`, `Safe-WriteProgress`, `ConvertTo-GuiResumoExec` e as chaves `Cleanup` e `GPORegistrySettings` de `$ScriptConfig`. Parâmetros de linha de comando e funções do catálogo da GUI foram mantidos.
- Menu de texto: o antigo submenu de utilitários (`Show-UtilitiesMenu`) já não era alcançável por nenhum menu.

### Preparar acesso remoto e TrustedHosts (porte do PWS.cmd)
- **Nova função `Initialize-AcessoRemoto`** (menu Rede e outros, opção L; GUI, categoria Rede): política de execução do usuário RemoteSigned, redes como Privadas, WinRM ligado com firewall liberado (Windows PowerShell 5.1 e 7), PowerShell 7 via `Update-PowerShell` e, opcionalmente, inclusão de hosts ou faixas no TrustedHosts.
- **TrustedHosts:** `-TrustedHosts 'NOTE-01,192.168.1.*'`, `-FaixaLocal` (calcula a /24 da rede atual) ou pergunta no console. Preserva o que já estava autorizado, não duplica e recusa `*` sozinho. Nenhuma faixa de IP é embutida (repositório público).
- Não cria conta nem senha de administrador (continua no "Remoto 1" da pasta Tecnologia).
- Simulação real (`Test-ModoSimulacao`): `-WhatIf` não altera nada. Política de execução gravada nos dois hosts (5.1 e 7); endpoint do 7 registrado após instalá-lo; recusa `*`, `**` e `*.*.*.*`; falhas do `Enable-PSRemoting` filho entram no resultado.
- Testado: parser limpo no 5.1 e no 7, simulação com `-WhatIf` (validação, faixa local, recusas), revisão independente. Não testado ao vivo com administrador (WinRM, firewall e TrustedHosts reais).

### Padrão visual v2 na GUI
- **Tokens v2 no `Gui.ps1`:** `$global:GuiTemas` (Claro e Escuro) agora deriva do bloco `TOKENS:START/END`, cópia de `_PADRAO_V2/gerados/tokens.psd1` v2.0.0 (Planilha_Mestra). Neutros esverdeados no lugar do azul acinzentado do GitHub, acento escuro clareado para `#4fb3a9` (antes ficava `#0f5c56` e perdia contraste), estados `Good`, `Attn`, `Crit` e `Info` do padrão. Alto contraste continua como exceção.
- **Hover, foco e pressionado:** botões, campos e itens de lista ganharam `ControlTemplate` com gatilhos (hover em `Accent`, foco com borda de 2 px, pressionado em `AccentSoft`/`AccentStrong`). Cartões de status mudam a borda no hover.
- **Forma:** raio 8 px nos cartões, 6 px em botões e campos, selo em pílula com fundo suave por estado; sombra só no tema claro (recurso `CartaoEfeito`). Fonte `Google Sans, Segoe UI` (cai para Segoe UI nas máquinas sem Google Sans).
- Nenhuma ação de manutenção foi tocada.

### Barra de progresso real na GUI (compressor de vídeos)
- **`Compress-Videos` agora informa o andamento:** lê o progresso do ffmpeg (`-progress pipe:1`) e calcula o percentual pela duração do vídeo. Vai para a barra (`Write-Progress`, via `Grant-WriteProgress`) e para o log a cada 10%, com estimativa de tempo restante (ex.: `aula.mp4 : 40% (faltam ~01:12)`).
- **GUI (`Gui.ps1`):** o timer de 700 ms lê o último `Write-Progress` do runspace e troca a barra de animada (indeterminada) para percentual real; o texto de status mostra a etapa. Sem progresso emitido, segue animada como antes. Barra mais alta (6 para 10 px). Vale para qualquer função que use `Grant-WriteProgress` (mais de 180 chamadas existentes).
- Lógica de leitura do progresso testada com ffmpeg real num vídeo sintético (12%, 27%, 43%... 100%; saída de erro limpa). A barra na janela da GUI não foi vista ao vivo.

### Vídeos: compressor novo e correção do conversor iVMS-4200
- **`Compress-Videos` + item "Comprimir vídeos (WhatsApp e e-mail)" na GUI (Ferramentas, ao lado do conversor iVMS-4200).** Comprime vídeos de qualquer formato que o ffmpeg leia para MP4 H.264 + AAC com faststart, salvando como `<nome>_comprimido.mp4`; **o original nunca é alterado nem apagado**. Perfis `Leve` (CRF 23, até 1080p), `Medio` (CRF 27, até 720p, padrão) e `Forte` (CRF 31, até 480p); nunca aumenta a resolução. `-TamanhoAlvoMB N` calcula o bitrate pela duração (margem de 8%) e vale no lugar do perfil; alvo pequeno demais é recusado com mensagem. Resultado que não fica menor que o original é descartado (aviso). Nome alternativo se já existir; `-SobrescreverExistente` força a troca; `-WhatIf` suportado. Argumentos do ffmpeg validados num vídeo de teste; a função não foi executada no Windows.
- **`Convert-IvmsCctvVideos` falhava em vídeo que não é HEVC** (ex.: `.mp4` do WhatsApp, H.264). Causa raiz: o comando sempre aplica `-bsf:v hevc_metadata` e `-tag:v hvc1`, que só existem para H.265 (ffmpeg abortava com código -22). Agora o codec é lido antes (`Get-VideoCodecName`: `ffprobe`, com fallback no texto do `ffmpeg -i`); se não for `hevc`, o arquivo é **ignorado com aviso** e contado à parte no resumo. Se o codec não puder ser lido, o comportamento antigo é mantido. Também: destino igual à origem (mesma pasta com "Sobrescrever") agora grava com nome alternativo (`_convN`) em vez de falhar com "same as Input".

### Rotina Colégio reestruturada
- `Invoke-Colegio` agora faz uma pré-checagem (administrador, 5 GB livres, bateria, internet e reinício pendente) e roda as etapas de `Get-ColegioEtapas`, na ordem: segurança, atualizações, remoções, privacidade, ajustes, limpeza por último e relatório. A lista é a fonte única da rotina e da GUI (`Show-ColegioEtapas` mostra as etapas sem executar).
- `Invoke-RotinaEtapas` registra o resultado real de cada etapa (OK, FALHOU, PULADA, SIMULADA, AUSENTE), contando exceções e erros escritos no log, e termina com o resumo e o caminho do log. Nunca reinicia sozinha.
- Desatendida por padrão: `-Wifi` (janela de senha), `-Apps` (seletor de apps) e `-Personalizacao` (menu clássico, tema escuro, sudo, relógio com segundos, histórico da área de transferência) são opcionais.
- Fora da rotina por decisão: `Grant-ExtraTweaks`, `Set-DnsGoogleCloudflare` e `Grant-HardenOfficeMacros` (as funções continuam existindo). `Disable-IPv6` fica. Removidos da rotina: o ponto de restauração duplicado, o backup duplicado e `New-FolderForced C:\SCript`.
- `Write-Log` passa a contar erros para o executor saber se uma etapa falhou.
### Adicionado
- `Invoke-UninstallReview` e categoria "Desinstalações" na GUI: lê apps da Store (todas as contas), programas que vêm com o notebook, programas instalados e programas do usuário atual, tudo com checkbox vazio; remove em modo silencioso só o que for marcado. Aceita `-SomenteRelatorio` e `-Itens`. Sem administrador, lista só a conta atual e avisa.
- Categoria "Scripts externos" na GUI com Atualizar pela URL, Chris Titus Toolbox e Ativador get.activated.win. As funções e o menu de texto (J) continuam como estavam; só não apareciam no catálogo da GUI.
### Alterado (Gui.ps1)
- Painel de status com cartões por rotina (Apps, Bloatware, Completa, Contas, Impressoras, Limpeza, Portáteis, Rede), guardado em `%APPDATA%\ScriptSupremo`.
- Todas as listas começam com o checkbox vazio; "Executar" roda as marcadas em sequência e mostra ✓ verde ou ✗ vermelho conforme o resultado real (exceção, linha de erro no log ou código de saída diferente de 0; 3010 conta como sucesso).
- Janela de checkbox única (Show-GuiCheckboxPicker) com Marcar todos e Desmarcar todos; no runspace de fundo substitui Show-CheckboxPicker.
- Nova categoria Bloatware (varredura, remover padrão, rotina completa) e item "Varredura de limpeza" na categoria Limpeza.
- Simular (WhatIf) sempre visível, marcado por padrão em ações destrutivas, com resumo e confirmação.
- Log ao vivo com filtro por nível e exportação em .txt; atalhos Ctrl+F e Enter; temas claro, escuro, automático e alto contraste (verde-petróleo #0f5c56).
- Sem Read-Host: entradas viram janelas; senhas só em janela mascarada, nunca gravadas.
- Campos para os parâmetros novos: senhas das contas Suporte e Colégio (SecureString), modo do perfil PowerShell (Básico ou Aprimorado), nome do notebook, modo de atualização do Windows (Listar, Críticas, Todas) e reinício automático (desligado por padrão). Nova ação "Atualizações do Windows (escolher o modo)" usa Grant-WindowsUpdates.
- Descrições do catálogo sincronizadas com as correções da revisão (PR #2).

### Adicionado (MaintenanceColegio.ps1)
- `Invoke-CleanupReview` (-Itens, -SomenteRelatorio): lista as áreas de limpeza com tamanho (TEMP, Windows\Temp, Prefetch, cache do Windows Update, WER, spooler, Windows.old) e limpa só as marcadas, respeitando -WhatIf.
- `Set-PrivacyBaseline`: função única que consolida `Grant-PrivacyAndBloatwarePrevention`, `Enable-PrivacyHardening` e `Grant-PrivacyTweaks` (união deduplicada dos ajustes de registro, com -WhatIf, contagem de falhas e checagem de `reg.exe`). As três antigas viraram wrappers obsoletos que só a chamam; na GUI a nova entrada é "Privacidade consolidada".

## [2.4.1] - 2026-08-17

### Removido
- **`ScriptSupremo.ps1`** removido do repositório — cópia legada que já estava fora do
  gate de CI ("cópia legada não auditada", ver `.github/workflows/lint.yml`) e nunca
  recebeu as correções aplicadas ao `MaintenanceColegio.ps1`. Auditoria de segurança
  encontrou 2 problemas sérios só nela, que motivaram a remoção em vez de correção:
  - **Senha real do Wi-Fi administrativo em texto claro no código-fonte** (já
    corrigida no `MaintenanceColegio.ps1` desde a "versão de auditoria com scrub de
    Wi-Fi", mas o scrub nunca chegou a esse arquivo antigo). Como o repositório é
    público, tratar como exposta -- decisão do Regnon foi não trocar a senha por
    enquanto.
  - **6 funções chamadas pelo menu de texto e nunca definidas** (`Cleanup-System`,
    `Invoke-AppsAndTools`, `Invoke-PrivacyTweaks`, `Invoke-RemoveAllBloatware`,
    `Optimize-Drives`, `Remove-Bloatware`) -- mesma classe de bug já corrigida no
    `MaintenanceColegio.ps1` na v2.0.0 ("antes eram funções-fantasma"), nunca
    propagada pro arquivo antigo.
  - `MaintenanceColegio.ps1` (o que `script.colegiomundodosaber.com.br` de fato
    entrega) não foi alterado por esta remoção -- CI verde, catálogo da GUI 100%
    íntegro (73/73 ações conferidas), tratamento de Wi-Fi já correto. Detalhe
    completo da auditoria em `AUDITORIA_2026-08-17.md` (arquivo local, não
    versionado de propósito -- não deve ir pro repositório público).

## [2.4.0] - 2026-08-14

### Alterado
- **`Remove-DuplicateFiles` reescrita**, com base no script pessoal do Regnon (`Softwares\PowerShell\Dedup-Hash-Mover.ps1`), adaptado para rodar integrado ao menu/GUI:
  - Detecção continua por **hash SHA256** (multi-pass: agrupa por tamanho antes de calcular hash). O método por padrão de nome ("arquivo (1).ext") foi **removido** nesta reescrita — a versão anterior o mantinha só como relatório; o script de referência não o tinha.
  - **Por padrão MOVE** as duplicatas pra revisão (reversível) em vez de apagar direto — `-Deletar` apaga de verdade.
  - **Backup automático** de cada duplicata antes de mover/deletar (`-SemBackup` desativa) — rede de segurança extra além do `-WhatIf`/`-Confirm`.
  - Gera **relatório CSV** (plano completo) e **resumo TXT** a cada execução real.
  - Nova estratégia de retenção **`Maior`** (mantém o arquivo de maior tamanho — útil pra fotos/vídeos reexportados com qualidades diferentes), além de `MaisAntigo`/`MaisNovo`.
  - Novos parâmetros: `-TiposArquivo` (filtro de extensão) e `-IncluirComuns` (atalho pros tipos mais duplicados: fotos/vídeos/documentos/zip).
  - **Ajuste de local dos artefatos**: diferente do script original (que gravava `_RELATORIOS`/`_DUPLICADOS`/`_BACKUP` dentro da própria pasta escaneada), aqui tudo fica centralizado em `C:\ScriptsLogs\Duplicatas_<data>\` — evita espalhar pastas novas dentro de Documentos/Imagens de quem está sendo atendido.
  - Catálogo da GUI atualizado com os novos parâmetros (`Manter` com 3 opções, `TiposArquivo`, `IncluirComuns`, `Deletar`, `SemBackup`).
  - **Testado ao vivo** (5 cenários, 14 verificações): `-WhatIf` não cria nada; execução padrão move + faz backup + gera CSV/TXT + preserva protegidos/únicos; `-Deletar` remove de verdade sem criar `_DUPLICADOS`; `-SemBackup` pula o backup; `-TiposArquivo` filtra corretamente.

## [2.3.1] - 2026-08-14

### Adicionado
- **Painéis redimensionáveis na GUI** (`GridSplitter`, como o Explorer do Windows): agora dá pra arrastar a barra entre Categorias/Ações, entre Ações/Detalhe, e entre a área do meio e o Log ao vivo. Barras destacam em verde ao passar o mouse; cada painel tem um tamanho mínimo (não dá pra arrastar até sumir).

## [2.3.0] - 2026-08-14

### Adicionado
- **`Remove-DuplicateFiles`** — nova função de limpeza: procura arquivos duplicados em pastas e subpastas por **duas formas complementares**:
  - **Hash (SHA256)** — conteúdo idêntico, sempre confiável. Só calcula hash dentro de grupos do mesmo tamanho (otimização).
  - **Nome semelhante** — padrões clássicos do Windows/navegador (`arquivo (1).ext`, `arquivo - Cópia.ext`, `arquivo - Copy.ext`, `arquivo_copy.ext`...), exigindo também o mesmo tamanho. Como o conteúdo pode diferir (hash não bate), esse grupo fica **só no relatório por padrão** — não remove nada sozinho; `-IncluirCandidatosPorNome` habilita a remoção também desse grupo.
  - Mantém **sempre 1 cópia** por grupo (a mais antiga por padrão, `-Manter MaisNovo` inverte) — nunca remove todas as cópias.
  - Protege nomes de sistema (`desktop.ini`, `Thumbs.db`, `.gitkeep`...) e ignora arquivos abaixo de `-TamanhoMinimoKB` (padrão 1 KB).
  - Pastas padrão: Downloads, Documentos, Área de Trabalho, Imagens, Vídeos, Música do usuário.
  - Suporta `-WhatIf`/`-Confirm`; `ConfirmImpact=High` pede confirmação por padrão (mesmo padrão de `Restore-SystemDefaults`).
  - **Deliberadamente fora da Rotina Completa de Limpeza (`Z`)** — requer revisão humana antes de rodar, não é acionada automaticamente por nenhuma rotina desatendida.
  - Menu: `⚙️ Limpeza e Otimização → N`. GUI: categoria Limpeza, com parâmetros estruturados (pastas, método, qual manter, tamanho mínimo, incluir candidatos por nome).
  - **Testado ao vivo** contra arquivos reais (não só sintaxe): grupos de hash reduzidos a 1 cópia, candidatos por nome preservados por padrão, arquivos protegidos e únicos intocados, `-WhatIf` não apaga nada, `-IncluirCandidatosPorNome` remove o grupo de revisão quando pedido.

### Corrigido
- **GUI: "Simular (WhatIf)" vazava para as próximas execuções** — o runspace de fundo é reaproveitado entre cliques; `$WhatIfPreference` só era setado quando o checkbox estava marcado, nunca resetado no `else`, então uma ação rodada com Simular deixava TODAS as ações seguintes em modo simulação (mesmo sem marcar) até fechar a janela. Corrigido: agora sempre define `$global:WhatIf`/`$WhatIfPreference` nas duas direções a cada execução.

## [2.2.2] - 2026-08-14

### Corrigido (bug real: "cliquei em Personalizar, travou o app")
- **Causa raiz:** a janela de preferências (`PrefsXaml`) referenciava `Style="{StaticResource GhostButton}"` e `{StaticResource AccentButton}`, definidos **apenas** nos recursos da janela principal. `StaticResource` é resolvido **na hora do parse**, dentro do próprio documento XAML — `PrefsXaml` não tinha esses estilos no seu próprio `<Window.Resources>`, então `XamlReader.Parse()` lançava exceção assim que o botão "Personalizar" era clicado. Uma exceção não tratada dentro de um `Add_Click` do WPF trava o `Dispatcher` da UI em vez de falhar visivelmente — daí o "travou o app".
- **Fix:** `PrefsXaml` ganhou seu próprio `<Window.Resources>` completo e autocontido (cores/fontes padrão + os dois estilos de botão), não depende mais de recursos externos pra fazer o parse.
- **Blindagem geral:** todo `Add_Click`/`Add_SelectionChanged`/`Add_TextChanged` da GUI agora está envolto em try/catch com `Show-GuiHandlerError` (log + MessageBox de erro visível), pra qualquer exceção futura nunca mais travar a janela silenciosamente.
- **Validado desta vez com o parser WPF real** (`[Windows.Markup.XamlReader]::Parse`, disponível neste ambiente Windows): as duas janelas parseiam sem erro, todos os controles nomeados resolvem via `FindName`, `Set-GuiAppearance` funciona nos dois temas, round-trip de preferências grava certo.

## [2.2.1] - 2026-08-14

### Corrigido (achado testando a GUI ao vivo)
- **Descrição pouco visível no painel de detalhe** — ganhou cabeçalho "DESCRIÇÃO" + divisor, igual ao de "PARÂMETROS", além de um texto de fallback ("Sem descrição disponível.") caso algum item fique sem uma no futuro.
- **`Restore-Registry`, `Restore-Registry-FromBackup` e `Rename-Notebook` usavam `Read-Host`** — travariam se chamadas pela GUI (o runspace de fundo não tem console pra digitar). Cada uma ganhou um parâmetro opcional (`-BkpPath` / `-NovoNome`) que pula o prompt quando fornecido; sem ele, o comportamento interativo do menu de texto continua idêntico.
- **`Add-WiFiNetwork`** ganhou `-WifiKey` opcional (prioridade sobre env/arquivo) pelo mesmo motivo, evitando o `Read-Host -AsSecureString` em background.

### Adicionado
- **Sugestões de argumentos**: parâmetros do catálogo podem ter um `Exemplo` (dica curta exibida abaixo do campo). Ex.: "Limpar Arquivos e Pastas Vazias" mostra `Ex.: D:\Outra Pasta;E:\Downloads`.
- **Novos parâmetros estruturados na GUI**: "Restaurar Registro" (pasta do backup), "Renomear Notebook" (novo nome), "Adicionar Rede Wi-Fi" (senha — campo **mascarado**, tipo `password`/`PasswordBox`).
- Dica dinâmica abaixo de "Argumentos extras" (muda conforme a ação tem ou não parâmetros estruturados).

## [2.2.0] - 2026-08-14

### Adicionado (GUI mais profissional)
- **Parâmetros por ação** na GUI: ações com `Params` no catálogo renderizam campos dinâmicos (texto/pastas/switch/escolha) — ex.: `Clear-Arquivos e Pastas Vazias` expõe `Path` e `IncludeEmptyFiles`. Campo **"Argumentos extras (avançado)"** disponível para qualquer ação (ex.: `-Verbose`), passado direto para a função (splat + args).
- **Botão ⚙ Personalizar**: janela de preferências com **tema (Escuro/Claro)**, **tamanho da fonte** (Pequeno/Médio/Grande), **confirmar ações destrutivas**, **auto-scroll do log** e **ocultar ações destrutivas**. Preferências persistidas em `%APPDATA%\ScriptSupremo\gui-prefs.json` e aplicadas ao vivo (tema/fonte via `DynamicResource`).
- **Ordem alfabética** em toda a GUI: categorias e ações ordenadas (`Sort-Object Cat, Titulo`).

## [2.1.0] - 2026-08-14

### Adicionado
- **Interface gráfica (WPF)** — `Gui.ps1`, aberta por `-Gui`, pelo item `K) Interface Gráfica` do menu, ou pela função `Show-Gui`. O menu de texto continua intacto (aditivo).
  - Orientada a dados: `Get-GuiActionCatalog` é a fonte única de ~69 ações (Categoria/Título/Função/Descrição/Destrutivo).
  - Busca em tempo real, filtro por categoria, painel de descrição, checkbox **Simular (WhatIf)**, destaque vermelho + confirmação para ações destrutivas, **log ao vivo** (tail do arquivo do `Write-Log`).
  - Execução em **runspace de fundo** (não trava a janela); trata thread **STA** (funciona em Windows PowerShell 5.1 e pwsh 7).
  - `Show-Gui` carrega o `Gui.ps1` do lado do script ou baixa do repositório (caminho `irm | iex`).
- CI passa a lintar `Gui.ps1` também (PSScriptAnalyzer); a checagem anti-fantasma segue no arquivo self-contained.

## [2.0.0] - 2026-08-13

### Corrigido
- **`$IsWindows11` nunca era definido** → agora `$global:IsWindows11 = build >= 22000`; destrava os tweaks de Win11 em `Grant-UITweaks`.
- **Config global sombreada**: `Grant-PrivacyAndBloatwarePrevention` e `Grant-UITweaks` declaravam `param([hashtable]$ScriptConfig)` e viravam no-op silencioso quando chamadas sem argumento — parâmetro removido, passam a usar o `$ScriptConfig` global.
- **`$WhatIf` nunca era setado** → novo parâmetro `[switch]$WhatIf`, ativando de fato os blocos `if (-not $WhatIf)`.
- **Checagem de Administrador** chamava `Write-Log` antes dele existir (load time) → trocado por `Write-Host`.
- **Dois caminhos de log divergentes** (`$ScriptConfig.LogFilePath` morto x hardcoded) → `Write-Log` agora deriva de `$ScriptConfig.LogFilePath` (fonte única).
- **Chamadas duplicadas** em `Invoke-Colegio` (`Backup-Registry`, `Clear-DeepSystemCleanup`) e `Invoke-Bloatware` (`Remove-SystemBloatware`) removidas.

### Implementado (antes eram funções-fantasma, chamadas mas nunca definidas)
- `Grant-PrivacyTweaks`, `Grant-ControlPanelTweaks`, `Grant-ExtraTweaks` (wrappers sobre `Set-SystemTweaks`).
- `Invoke-AppsAndTools` (orquestrador de Instalação e Ferramentas).
- `Restore-ControlPanelTweaks` (restore focada de Painel de Controle/Explorer).

### Adicionado
- **Menu principal**: `I) Limpeza e Otimização`, `J) Diagnósticos`; `G) Restaurações` passou a abrir o menu completo (`Invoke-Undo` virou opção `Z` interna).
- **Funções órfãs** organizadas nos menus: `Clear-EmptyFilesAndFolders`, `Remove-WindowsOld`, `Restore-Registry-FromBackup`, `Undo-PrivacyHardening`, `Restore-SystemDefaults`, `Update-WindowsAndDrivers`, `Update-PowerShell`, `Enable-PrivacyHardening`, `Grant-HardenOfficeMacros`, submenu `Show-PersonalizationTweaksMenu`.
- **Pré-flight** (`Show-EnvironmentCheck`): admin, build do SO, winget, PSWindowsUpdate, Proteção do Sistema, reboot pendente, espaço livre.
- **Relatório final** (`Show-CleanupReport`): GB liberados após a limpeza.
- **Modo desatendido** (`-Unattended`): roda a Rotina Colégio sem menu e encerra.
- **Lista de apps externalizável** (`Apps.json`; ver `Apps.example.json`) com fallback embutido.
- **`#Requires -Version 5.1` / `-RunAsAdministrator`**.
- **`Read-MenuKey`**: leitor único de tecla de menu (padroniza a leitura antes dispersa entre enum e char).
- **CI de lint** (GitHub Actions): PSScriptAnalyzer + verificação AST de funções chamadas-mas-não-definidas.

### Robustez
- `New-SystemRestorePoint` agora habilita a Proteção do Sistema e remove o throttle de 24h antes do checkpoint.
- `Update-WindowsAndDrivers` guarda `winget`/`PSWindowsUpdate` ausentes sem derrubar a rotina.

## [1.x] - até 2026-08-13
- Versão de auditoria com scrub de Wi-Fi (ver histórico do git). Correções numeradas (#2, #3, #6, #12, #13) embutidas como comentários no código.
