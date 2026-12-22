# Colegio (Script Supremo)

Repositório PÚBLICO `RegnonMolina/Colegio`, clone oficial em `C:\Dev\Colegio`. Scripts de manutenção das estações do Colégio Mundo do Saber, executados nas máquinas via `irm | iex` a partir da branch `main`.

## Atenção
- Push na `main` já é produção: chega na hora a todas as máquinas. Trabalhar em branch e PR.
- Repositório público: nunca commitar senha, chave, token, IP ou dado interno sensível. Segredos só por referência ao cofre.
- A cópia privada antiga "Script-Supremo" está arquivada e divergente; não é fonte.

## Arquivos
- `MaintenanceColegio.ps1`: script principal (funções de manutenção, Write-Log, menu de texto).
- `Gui.ps1`: interface WPF; lê o log do principal pelas tags do Write-Log (`[ERRO]`, `[CRÍTICO]`, `[AVISO]`, `[SUCESSO]`, `[INFORMAÇÃO]`).
- Estrutura interna (refatoração de dez/2026, comportamento idêntico): `Get-SupremoAcoes` é o registro único de ações (a GUI deriva dele o catálogo e as rotinas); `Get-SupremoSequencia` + `Invoke-SupremoSequencia` descrevem os orquestradores `Invoke-*` como lista de etapas; `Show-MenuSupremo` desenha os menus de texto a partir de itens; `Get-SupremoLogPath`/`Get-SupremoPastaLogs` centralizam caminhos e `Get-SupremoNiveisLog` os níveis do log; `Get-PerfilSupremoTexto` guarda o texto entregue do perfil; `New-GuiSessionState` monta os runspaces da GUI. Dado compartilhado entre os dois arquivos vira função no principal (o runspace só copia funções com hífen e poucos globais). Código morto removido: menus e confirmações sem chamador, `Safe-WriteProgress`, `Grant-TrackProgress`, `ConvertTo-GuiResumoExec` e as chaves `Cleanup`/`GPORegistrySettings` de `$ScriptConfig`.
- `Apps.example.json` e `WiFi.local.example.json`: modelos de configuração local.
- `CHANGELOG.md` e `README.md`: histórico e uso.

## Visual (padrão v2, desde 03/12/2026)
- Fonte dos valores: `_PADRAO_V2/gerados/tokens.psd1` (repositório Planilha_Mestra, `tokens-v2.json`). O `Gui.ps1` é baixado sozinho via `irm | iex` e não pode ler arquivo do disco, então o bloco `TOKENS:START/END` no topo do `Gui.ps1` é uma **cópia** do psd1. Mudou o token? Regerar lá e copiar o bloco para cá; nunca inventar hex no `Gui.ps1`.
- `ConvertTo-GuiTemaV2` traduz os nomes v2 (`Paper`, `Surface`, `Crit`...) para os recursos que o XAML usa (`Bg`, `Panel`, `Danger`...); `Set-GuiTokens` aplica cores e a sombra do cartão (`CartaoEfeito`).
- Estilos com gatilhos de hover e foco ficam em `$global:GuiEstilosXaml` (botões, campos e itens de lista). ComboBox e CheckBox usam o modelo padrão do WPF (sem hover próprio).
- Alto contraste não vem do v2 (exceção de acessibilidade). Ícone da janela usa sempre o acento `#10b26c` (cache em `%APPDATA%\ScriptSupremo\app-icon.png`; apagar para regerar).

## Layout da GUI (dez/2026)
Barra superior, coluna principal rolável (rotinas em cartões, catálogo com chips) e coluna lateral fixa (fila de execução e log recolhível). A fila é o mecanismo de marcação de sempre: `$st.Marcados` (por Função) e `GuiAcaoItemV2.Marcado`; `$filaEfetiva` é a fonte da fila fora da execução (marcadas, na ordem do catálogo, mesmo as que o filtro esconde; sem nenhuma marcada, a ação selecionada) e `$filaVisivel` escolhe entre ela e `$st.Fila` (o que realmente roda, durante a execução, quando tudo na fila fica travado). `$montarFila` usa `$filaEfetiva` e, se nada estiver marcado, cai em `$st.Selecao`. `$atualizarMarcadas` redesenha fila, aviso, botão Executar (Perigoso se houver destrutiva) e atualiza no lugar os selos dos cartões (`$atualizarSelosCards` / `Set-GuiCardFila`); `$renderCards` só remonta os cartões quando muda catálogo/status, tema ou preferências. Ações ocultas por preferência ficam em `$st.Ocultas` (recalcular com `$recalcularOcultas` ao mudar preferências). A busca tem atraso de 200 ms (`$timerBusca`). Decisões de produto: a fila é independente do filtro e a coluna lateral não tem GridSplitter. `LstCategorias` é um ListBox de chips `{ Nome; Contagem }` (usar `$catAtual`, não `SelectedItem` como texto). O log (`TxtLog`) é um RichTextBox com documento trocado de uma vez (`$renderLog`), parágrafos de até 100 linhas (`Tag` = contagem, via `$paragrafosDoLog`; o corte do começo tira um parágrafo por vez, então a tela fica entre ~900 e 1000), um Run por sequência de linhas do mesmo nível e no máximo `$st.LogMax` (1000) linhas na tela (a lista completa fica em `$st.Linhas`); Copiar usa `$textoLog`. Criar um Run ou Paragraph por linha é lento (cerca de 1 ms cada). TextBlock criado em código dentro de contêiner ainda solto não recebe o estilo implícito: definir `Foreground` por `SetResourceReference`. Para provar visualmente: montar a janela com o catálogo real e renderizar com `RenderTargetBitmap` por cima do `Background` da janela (o conteúdo é transparente).

## Paleta (2026-12-21)
Branco Polar `#edf0ee` (tema claro) e Grafite `#1c1f22` (tema escuro) como neutros; destaque Verde Esmeralda `#10b26c` (10%), texto sobre o verde em Grafite (branco reprova, 2,8:1). Hover `#0e9a5e` no claro. O verde-petróleo `#0f5c56` não volta como cor de marca: o CI falha se aparecer em `Gui.ps1` fora de comentários. Estados (Good, Attn, Crit, Info) e alto contraste ficam como estavam.
- Botão de ação perigosa: estilo próprio `BotaoPerigoso` (fundo `Danger`, texto `OnCrit`, hover só por opacidade, nunca vira verde); `New-GuiBotao -Perigoso`. O runspace de fundo (`New-GuiWorkerRunspace`) recebe `GuiTokensV2`, senão os diálogos perdem a FontFamily.

## Validação obrigatória antes de publicar
Todos os `.ps1` devem passar no parser do PowerShell sem erro:

```powershell
Get-ChildItem *.ps1 | ForEach-Object {
    $t = $null; $e = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$t, [ref]$e)
    "$($_.Name): $($e.Count) erro(s)"
}
```

O CI (`.github/workflows/lint.yml`) roda PSScriptAnalyzer (severidade Error) e o anti-fantasma do arquivo principal.
