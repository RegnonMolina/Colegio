# ============================================================================
# Gui.ps1: interface gráfica (WPF) do Script Supremo de Manutenção
# ============================================================================
# Orientada a dados: Get-SupremoAcoes (no MaintenanceColegio.ps1, via Get-GuiActionCatalog) é a
# fonte única das ações (Categoria, Título, Função, Descrição, Destrutivo, Parâmetros, Cartão). A janela renderiza o catálogo
# em ordem alfabética.
#
# Dot-sourced pelo MaintenanceColegio.ps1 via Show-Gui. As funções reais já estão
# no escopo quando este arquivo roda. Requer WPF (Windows + .NET).
#
# Recursos desta versão:
#  - Layout por tarefas (dez/2026): barra superior (busca global, administrador, tema, Personalizar),
#    "Rotinas completas" em cartões, "Catálogo de ações" com categorias em chips e linhas com botão
#    Adicionar/Tirar da fila, coluna lateral fixa "Fila de execução" (itens numerados, parâmetros da
#    ação selecionada, aviso de destrutiva, Executar) e "Andamento e log" recolhível com log colorido.
#  - Cartões das rotinas (Apps, Bloatware, Completa, Contas, Impressoras, Limpeza, Portáteis, Rede):
#    selo Pronta/Na fila, última execução e resultado (sucesso, aviso, erro),
#    guardados em %APPDATA%\ScriptSupremo\gui-status.json. Clicar no cartão abre a ação.
#  - Janela de checkbox única (Show-GuiCheckboxPicker) para bloatware, apps portáteis,
#    apps e impressoras, com "Marcar todos" e "Desmarcar todos". No runspace de fundo
#    ela substitui Show-CheckboxPicker, então as funções do MaintenanceColegio a usam
#    sem alteração.
#  - Nenhum Read-Host dentro do GUI: no runspace de fundo, Read-Host é substituído por
#    Read-GuiHost (janela de texto; senha em janela mascarada, nunca gravada; perguntas
#    (s/n) viram Sim/Não).
#  - Antes de executar uma ação destrutiva, resumo do que vai acontecer e pedido de
#    confirmação. As ações sempre rodam de verdade (sem modo de simulação na GUI).
#  - Log ao vivo com filtro por nível (aviso, erro, info, sucesso, todos) e exportação
#    em .txt. Cópia do log para a área de transferência.
#  - Atalhos: Ctrl+F foca a busca; Enter executa a ação selecionada (fora de campos de
#    texto); Ctrl+Enter executa de qualquer lugar; Esc fecha.
#  - Temas: Automático (segue o Windows), Claro, Escuro e Alto contraste. Cores em um
#    único lugar ($global:GuiTemas), derivado dos tokens do padrão visual v2 (bloco
#    TOKENS:START/END abaixo). Paleta 2026-12-21: Branco Polar #edf0ee (claro), Grafite #1c1f22 (escuro), destaque Verde Esmeralda #10b26c.
#  - Todo manipulador de evento (Click, SelectionChanged, TextChanged, etc.) tem
#    try/catch com Show-GuiHandlerError.
#  - Parâmetros por ação com campos dinâmicos (pastas, arquivos, senha mascarada),
#    argumentos extras, comando equivalente e janela que
#    lembra tamanho, posição e última ação.
# ============================================================================

Add-Type -AssemblyName PresentationFramework -ErrorAction SilentlyContinue
Add-Type -AssemblyName PresentationCore      -ErrorAction SilentlyContinue
Add-Type -AssemblyName WindowsBase           -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.Windows.Forms  -ErrorAction SilentlyContinue  # FolderBrowserDialog para os campos de pasta
Add-Type -AssemblyName System.Drawing        -ErrorAction SilentlyContinue  # gera o ícone da janela sem depender de arquivo externo

# ----------------------------------------------------------------------------
# Tokens de cor: ÚNICO lugar onde as cores são definidas. A janela e os diálogos
# leem estes valores via DynamicResource, então trocar o tema não exige mexer em XAML.
# Globais (e não $script:) para o runspace de fundo enxergar os mesmos valores.
#
# Padrão visual v2 (DESIGN.md seções 3 e 11.5). Este arquivo é baixado sozinho do GitHub
# (irm | iex), então não lê tokens.psd1 do disco: o bloco abaixo é uma CÓPIA dos valores de
# _PADRAO_V2/gerados/tokens.psd1 (Planilha_Mestra, versão 2.0.0), só dos tokens que a GUI usa.
# Para atualizar: copiar do psd1 gerado, nunca inventar valor aqui.
# ----------------------------------------------------------------------------
# TOKENS:START (copiado de tokens.psd1 v2.0.0)
$global:GuiTokensV2 = @{
    Versao = '2.0.0'
    Fonte  = 'Google Sans, Segoe UI'
    Claro = @{
        Paper = '#edf0ee'; Surface = '#ffffff'; Surface2 = '#e3e7e5'
        Ink = '#1c1f22'; Ink2 = '#4a5250'; Line = '#d3d9d6'; LineCtl = '#7a8480'
        Accent = '#10b26c'; AccentStrong = '#0e9a5e'; AccentSoft = '#d6f0e3'; OnAccent = '#1c1f22'
        Good = '#2c7341'; GoodSoft = '#e2f1e6'; Attn = '#855400'; AttnSoft = '#f8ecd2'
        Crit = '#b3261e'; CritSoft = '#fbe4e1'; Info = '#2b568c'; InfoSoft = '#e3ecf7'
        OnCrit = '#ffffff'; Sombra = $true
    }
    Escuro = @{
        Paper = '#1c1f22'; Surface = '#24282c'; Surface2 = '#2c3136'
        Ink = '#edf0ee'; Ink2 = '#a9b1ae'; Line = '#343a3f'; LineCtl = '#6b7570'
        Accent = '#10b26c'; AccentStrong = '#3dcb8b'; AccentSoft = '#1f3b2f'; OnAccent = '#1c1f22'
        Good = '#6fcf8a'; GoodSoft = '#1c3326'; Attn = '#e3b54f'; AttnSoft = '#35290f'
        Crit = '#f08a80'; CritSoft = '#3a1f1c'; Info = '#8db6e8'; InfoSoft = '#1d2c42'
        OnCrit = '#2a0a08'; Sombra = $false
    }
}
# TOKENS:END

# Converte um tema v2 para os nomes de recurso que o XAML da GUI já usa (Bg, Panel, Ink...).
# Nomes novos: BorderCtl (borda de controle), AccentStrong, AccentSoft e os fundos suaves de estado.
function ConvertTo-GuiTemaV2 {
    param($T)
    return @{
        Bg='' + $T.Paper; Panel='' + $T.Surface; PanelDark='' + $T.Surface2
        Ink='' + $T.Ink; Muted='' + $T.Ink2; Border='' + $T.Line; BorderCtl='' + $T.LineCtl
        Accent='' + $T.Accent; AccentInk='' + $T.OnAccent; AccentStrong='' + $T.AccentStrong
        AccentSoft='' + $T.AccentSoft; Selecao='' + $T.AccentSoft
        Danger='' + $T.Crit; DangerSoft='' + $T.CritSoft; OnCrit='' + $T.OnCrit
        Sucesso='' + $T.Good; SucessoSoft='' + $T.GoodSoft
        Aviso='' + $T.Attn; AvisoSoft='' + $T.AttnSoft
        Func='' + $T.Info; FuncSoft='' + $T.InfoSoft
        Sombra=[bool]$T.Sombra
    }
}

$global:GuiTemas = @{
    Escuro = ConvertTo-GuiTemaV2 $global:GuiTokensV2.Escuro
    Claro  = ConvertTo-GuiTemaV2 $global:GuiTokensV2.Claro
    # Alto contraste: leitura em qualquer luz (acessibilidade). Exceção declarada: não vem do v2.
    # Destaque em amarelo para ficar visível.
    AltoContraste = @{ Bg='#000000'; Panel='#000000'; PanelDark='#000000'; Ink='#ffffff'; Muted='#e0e0e0'; Border='#ffffff'; BorderCtl='#ffffff'; Accent='#ffcc00'; AccentInk='#000000'; AccentStrong='#ffe066'; AccentSoft='#333300'; Selecao='#333300'; Danger='#ff5c5c'; DangerSoft='#000000'; OnCrit='#000000'; Sucesso='#5cff8a'; SucessoSoft='#000000'; Aviso='#ffd866'; AvisoSoft='#000000'; Func='#7fd4ff'; FuncSoft='#000000'; Sombra=$false }
}

# ----------------------------------------------------------------------------
# Pasta de dados e preferências (JSON em %APPDATA%\ScriptSupremo)
# ----------------------------------------------------------------------------
function Get-GuiPastaDados {
    $dir = Join-Path $env:APPDATA 'ScriptSupremo'
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    return $dir
}

function Get-GuiPrefsPath {
    return (Join-Path (Get-GuiPastaDados) 'gui-prefs.json')
}

function Get-GuiPrefs {
    $padrao = [pscustomobject]@{
        Tema='Automatico'           # Automatico | Claro | Escuro | AltoContraste
        Fonte=13
        ConfirmarDestrutivas=$true
        AutoScrollLog=$true
        OcultarDestrutivas=$false
        CategoriasOcultas=@()       # nomes de categorias ocultas da lista de ações
        JanelaLargura=$null
        JanelaAltura=$null
        JanelaX=$null
        JanelaY=$null
        JanelaMaximizada=$false
        UltimaCategoria=$null
        UltimaAcao=$null
    }
    try {
        $p = Get-GuiPrefsPath
        if (Test-Path -LiteralPath $p) {
            $j = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($k in $padrao.PSObject.Properties.Name) {
                if ($null -ne $j.$k) { $padrao.$k = $j.$k }
            }
        }
    } catch { }
    # Migração: o tema "Petróleo" foi unificado no tema Claro (mesma cor principal).
    if ($padrao.Tema -eq 'Petroleo' -or $padrao.Tema -eq 'Petróleo (CMS)') { $padrao.Tema = 'Claro' }
    # ConvertFrom-Json devolve o item sozinho quando o array tinha 1 elemento: normaliza.
    $padrao.CategoriasOcultas = if ($null -eq $padrao.CategoriasOcultas) { @() } else { @($padrao.CategoriasOcultas) }
    return $padrao
}

function Save-GuiPrefs {
    param($Prefs)
    try { $Prefs | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Get-GuiPrefsPath) -Encoding UTF8 } catch { }
}

# ----------------------------------------------------------------------------
# Status das rotinas (cartões) e resultado das execuções
# ----------------------------------------------------------------------------
function Get-GuiStatusPath {
    return (Join-Path (Get-GuiPastaDados) 'gui-status.json')
}

function Get-GuiStatus {
    $mapa = @{}
    try {
        $p = Get-GuiStatusPath
        if (Test-Path -LiteralPath $p) {
            $j = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($prop in $j.PSObject.Properties) { $mapa[$prop.Name] = $prop.Value }
        }
    } catch { }
    return $mapa
}

function Set-GuiRotinaStatus {
    param([string]$Rotina, [string]$Resultado, [string]$Acao)
    try {
        $mapa = Get-GuiStatus
        $mapa[$Rotina] = [pscustomobject]@{ Quando = (Get-Date).ToString('yyyy-MM-dd HH:mm'); Resultado = $Resultado; Acao = $Acao }
        $saida = [ordered]@{}
        foreach ($k in ($mapa.Keys | Sort-Object)) { $saida[$k] = $mapa[$k] }
        [pscustomobject]$saida | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Get-GuiStatusPath) -Encoding UTF8
    } catch { }
}

function Get-GuiRotinaPorFunc {
    param([string]$Func, [Parameter(Mandatory)]$Rotinas)
    foreach ($k in $Rotinas.Keys) {
        if ($Rotinas[$k] -eq $Func) { return $k }
    }
    return $null
}

# Níveis: 'erro', 'aviso', 'sucesso' ou 'info'. Lê a tag que o Write-Log grava (em português:
# [ERRO], [CRÍTICO], [AVISO], [SUCESSO]) e também as tags em inglês usadas pela própria GUI.
# Recarregar a GUI (irm | iex na mesma janela) descarta as regex em cache da versão anterior.
$script:GuiRegexNivel = $null
function ConvertTo-GuiNivelLog {
    param([string]$Linha)
    # Regras montadas uma única vez (por runspace) a partir da coluna Gui da tabela do principal:
    # para cada nível, as tags em inglês (Type) e em português (Tag).
    if (-not $script:GuiRegexNivel) {
        $niveis = @(Get-SupremoNiveisLog)
        $script:GuiRegexNivel = @(foreach ($gui in 'erro', 'aviso', 'sucesso') {
            $tags = foreach ($n in $niveis) { if ($n.Gui -eq $gui) { [regex]::Escape($n.Type); [regex]::Escape($n.Tag) } }
            [pscustomobject]@{ Nivel = $gui; Regex = [regex]::new('\[(' + ($tags -join '|') + ')\]', 'IgnoreCase, CultureInvariant') }
        })
    }
    foreach ($regra in $script:GuiRegexNivel) { if ($regra.Regex.IsMatch($Linha)) { return $regra.Nivel } }
    return 'info'
}

# Resultado de uma execução a partir dos níveis do log gerado durante ela.
function Get-GuiResultadoExec {
    param([object[]]$Niveis, [bool]$FalhaTecnica, [int]$CodigoSaida = 0)
    # Código de saída diferente de 0 (3010 = sucesso com reinício pendente) também conta como falha.
    if ($CodigoSaida -ne 0 -and $CodigoSaida -ne 3010) { return 'erro' }
    if ($FalhaTecnica -or ($Niveis -contains 'erro')) { return 'erro' }
    if ($Niveis -contains 'aviso') { return 'aviso' }
    return 'sucesso'
}

# ----------------------------------------------------------------------------
# Ícone da janela (gerado uma vez e cacheado em %APPDATA%\ScriptSupremo)
# ----------------------------------------------------------------------------
function Get-GuiAppIconPath {
    param($AccentHex = '#10b26c')
    try {
        $caminho = Join-Path (Get-GuiPastaDados) 'app-icon.png'
        if (Test-Path -LiteralPath $caminho) { return $caminho }

        $tam = 256
        $bmp = New-Object System.Drawing.Bitmap($tam, $tam)
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        try {
            $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
            $g.Clear([System.Drawing.Color]::Transparent)
            $cor = [System.Drawing.ColorTranslator]::FromHtml($AccentHex)
            $brush = New-Object System.Drawing.SolidBrush($cor)
            $raio = 48
            $path = New-Object System.Drawing.Drawing2D.GraphicsPath
            $d = $raio * 2
            $path.AddArc(0, 0, $d, $d, 180, 90)
            $path.AddArc($tam - $d, 0, $d, $d, 270, 90)
            $path.AddArc($tam - $d, $tam - $d, $d, $d, 0, 90)
            $path.AddArc(0, $tam - $d, $d, $d, 90, 90)
            $path.CloseFigure()
            $g.FillPath($brush, $path)

            $fonte = New-Object System.Drawing.Font('Segoe UI', 92, [System.Drawing.FontStyle]::Bold)
            $fmt = New-Object System.Drawing.StringFormat
            $fmt.Alignment = [System.Drawing.StringAlignment]::Center
            $fmt.LineAlignment = [System.Drawing.StringAlignment]::Center
            $rect = New-Object System.Drawing.RectangleF(0, 0, $tam, $tam)
            $g.DrawString('SS', $fonte, [System.Drawing.Brushes]::Black, $rect, $fmt)
        } finally { $g.Dispose() }

        $bmp.Save($caminho, [System.Drawing.Imaging.ImageFormat]::Png)
        $bmp.Dispose()
        return $caminho
    } catch { return $null }
}

# ----------------------------------------------------------------------------
# Catálogo de ações: vem do principal (Get-SupremoAcoes), fonte única também dos cartões de status.
# ----------------------------------------------------------------------------
function Get-GuiActionCatalog {
    param([switch]$SemApps)
    if (-not (Get-Command Get-SupremoAcoes -ErrorAction SilentlyContinue)) {
        throw 'MaintenanceColegio.ps1 desatualizado: falta Get-SupremoAcoes. Atualize o script principal (irm https://raw.githubusercontent.com/RegnonMolina/Colegio/main/MaintenanceColegio.ps1 | iex) e abra a GUI de novo.'
    }
    Get-SupremoAcoes -SemApps:$SemApps
}

# Título de uma ação para exibir na interface: "(sem título)" quando o catálogo traz título nulo ou vazio.
function Get-GuiTituloAcao {
    param($Acao)
    $t = [string]$Acao.Titulo
    if ([string]::IsNullOrWhiteSpace($t)) { return '(sem título)' }
    return $t
}

# Rotinas dos cartões de status, na ordem alfabética do rótulo, a partir do catálogo já carregado.
# Chave = rótulo do cartão (campo Cartao do catálogo); valor = Função.
function Get-GuiRotinas {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Catalogo)
    $rotinas = [ordered]@{}
    foreach ($a in ($Catalogo | Where-Object { $_.Cartao } | Sort-Object Cartao)) { $rotinas[$a.Cartao] = $a.Func }
    return $rotinas
}

# ----------------------------------------------------------------------------
# Estilos compartilhados (ResourceDictionary). Usa só DynamicResource: assim o XAML
# faz parse sozinho em qualquer janela, sem depender dos recursos do dono.
# ----------------------------------------------------------------------------
$global:GuiEstilosXaml = @'
<ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                    xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
  <Style TargetType="TextBlock">
    <Setter Property="Foreground" Value="{DynamicResource Ink}"/>
    <Setter Property="FontSize" Value="{DynamicResource FSBody}"/>
  </Style>
  <Style x:Key="RotuloCaps" TargetType="TextBlock">
    <Setter Property="Foreground" Value="{DynamicResource Muted}"/>
    <Setter Property="FontSize" Value="{DynamicResource FSCaps}"/>
    <Setter Property="FontWeight" Value="SemiBold"/>
    <Setter Property="Margin" Value="0,10,0,4"/>
  </Style>
  <Style TargetType="CheckBox">
    <Setter Property="Foreground" Value="{DynamicResource Ink}"/>
    <Setter Property="FontSize" Value="{DynamicResource FSBody}"/>
    <Setter Property="Margin" Value="0,3"/>
  </Style>
  <!-- Campo: borda de controle (BorderCtl); hover e foco em Accent (gatilhos do padrão v2). -->
  <Style TargetType="TextBox">
    <Setter Property="Background" Value="{DynamicResource PanelDark}"/>
    <Setter Property="Foreground" Value="{DynamicResource Ink}"/>
    <Setter Property="CaretBrush" Value="{DynamicResource Ink}"/>
    <Setter Property="BorderBrush" Value="{DynamicResource BorderCtl}"/>
    <Setter Property="BorderThickness" Value="1"/>
    <Setter Property="FontSize" Value="{DynamicResource FSBody}"/>
    <Setter Property="Padding" Value="8,5"/>
    <Setter Property="VerticalContentAlignment" Value="Center"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="TextBox">
          <Border x:Name="Raiz" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                  BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" SnapsToDevicePixels="True">
            <ScrollViewer x:Name="PART_ContentHost" Focusable="False" Padding="{TemplateBinding Padding}"
                          HorizontalScrollBarVisibility="Hidden" VerticalScrollBarVisibility="Hidden"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Raiz" Property="BorderBrush" Value="{DynamicResource Accent}"/></Trigger>
            <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Raiz" Property="BorderBrush" Value="{DynamicResource Accent}"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.45"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style TargetType="PasswordBox">
    <Setter Property="Background" Value="{DynamicResource PanelDark}"/>
    <Setter Property="Foreground" Value="{DynamicResource Ink}"/>
    <Setter Property="CaretBrush" Value="{DynamicResource Ink}"/>
    <Setter Property="BorderBrush" Value="{DynamicResource BorderCtl}"/>
    <Setter Property="FontSize" Value="{DynamicResource FSBody}"/>
    <Setter Property="Padding" Value="8,5"/>
  </Style>
  <!-- Lista suspensa com modelo próprio: o modelo padrão do WPF ignora Background e deixava o texto claro
       sobre fundo branco no tema escuro. Caixa, seta e lista usam só tokens. -->
  <Style TargetType="ComboBox">
    <Setter Property="Background" Value="{DynamicResource PanelDark}"/>
    <Setter Property="Foreground" Value="{DynamicResource Ink}"/>
    <Setter Property="BorderBrush" Value="{DynamicResource BorderCtl}"/>
    <Setter Property="FontSize" Value="{DynamicResource FSBody}"/>
    <Setter Property="Padding" Value="8,4,28,4"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ComboBox">
          <Grid SnapsToDevicePixels="True">
            <ToggleButton x:Name="Alternar" Focusable="False" ClickMode="Press"
                          IsChecked="{Binding IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}">
              <ToggleButton.Template>
                <ControlTemplate TargetType="ToggleButton">
                  <Border x:Name="Raiz" Background="{DynamicResource PanelDark}" BorderBrush="{DynamicResource BorderCtl}" BorderThickness="1" CornerRadius="6">
                    <Path HorizontalAlignment="Right" VerticalAlignment="Center" Margin="0,0,10,0" Data="M0,0 L4,4 L8,0"
                          Stroke="{DynamicResource Ink}" StrokeThickness="1.6"/>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Raiz" Property="BorderBrush" Value="{DynamicResource Accent}"/></Trigger>
                    <Trigger Property="IsChecked" Value="True"><Setter TargetName="Raiz" Property="BorderBrush" Value="{DynamicResource Accent}"/></Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </ToggleButton.Template>
            </ToggleButton>
            <ContentPresenter IsHitTestVisible="False" Margin="{TemplateBinding Padding}" VerticalAlignment="Center" HorizontalAlignment="Left"
                              Content="{TemplateBinding SelectionBoxItem}" ContentTemplate="{TemplateBinding SelectionBoxItemTemplate}"
                              ContentTemplateSelector="{TemplateBinding ItemTemplateSelector}" ContentStringFormat="{TemplateBinding SelectionBoxItemStringFormat}"/>
            <Popup x:Name="PART_Popup" Placement="Bottom" IsOpen="{TemplateBinding IsDropDownOpen}" AllowsTransparency="True" Focusable="False" PopupAnimation="Fade">
              <Border Background="{DynamicResource Panel}" BorderBrush="{DynamicResource BorderCtl}" BorderThickness="1" CornerRadius="6" Margin="0,2,0,0"
                      MinWidth="{Binding ActualWidth, RelativeSource={RelativeSource TemplatedParent}}" MaxHeight="260">
                <ScrollViewer VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
                  <ItemsPresenter KeyboardNavigation.DirectionalNavigation="Contained"/>
                </ScrollViewer>
              </Border>
            </Popup>
          </Grid>
          <ControlTemplate.Triggers>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.45"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style TargetType="ComboBoxItem">
    <Setter Property="Background" Value="{DynamicResource Panel}"/>
    <Setter Property="Foreground" Value="{DynamicResource Ink}"/>
    <Setter Property="Padding" Value="8,4"/>
  </Style>
  <Style TargetType="ListBox">
    <Setter Property="Background" Value="{DynamicResource Panel}"/>
    <Setter Property="Foreground" Value="{DynamicResource Ink}"/>
    <Setter Property="BorderBrush" Value="{DynamicResource Border}"/>
    <Setter Property="FontSize" Value="{DynamicResource FSBody}"/>
  </Style>
  <Style TargetType="ListBoxItem">
    <!-- Nome para leitores de tela (UIA): a lista de ações usa GuiAcaoItemV2.NomeAcessivel; listas sem a propriedade ficam com o nome padrão. -->
    <Setter Property="AutomationProperties.Name" Value="{Binding NomeAcessivel}"/>
    <Setter Property="Foreground" Value="{DynamicResource Ink}"/>
    <Setter Property="Padding" Value="8,5"/>
    <Setter Property="HorizontalContentAlignment" Value="Stretch"/>
    <Setter Property="BorderThickness" Value="0"/>
    <Setter Property="BorderBrush" Value="Transparent"/>
    <Setter Property="Background" Value="Transparent"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ListBoxItem">
          <Border x:Name="Raiz" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                  BorderThickness="2" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
            <ContentPresenter HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" VerticalAlignment="{TemplateBinding VerticalContentAlignment}"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Raiz" Property="Background" Value="{DynamicResource PanelDark}"/></Trigger>
            <Trigger Property="IsSelected" Value="True"><Setter TargetName="Raiz" Property="Background" Value="{DynamicResource Selecao}"/></Trigger>
            <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Raiz" Property="BorderBrush" Value="{DynamicResource Accent}"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="BotaoPrimario" TargetType="Button">
    <Setter Property="Background" Value="{DynamicResource Accent}"/>
    <Setter Property="Foreground" Value="{DynamicResource AccentInk}"/>
    <Setter Property="BorderBrush" Value="Transparent"/>
    <Setter Property="BorderThickness" Value="2"/>
    <Setter Property="Padding" Value="14,6"/>
    <Setter Property="FontWeight" Value="SemiBold"/>
    <Setter Property="FontSize" Value="{DynamicResource FSBody}"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="Button">
          <Border x:Name="Raiz" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                  BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" RecognizesAccessKey="True"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Raiz" Property="Background" Value="{DynamicResource AccentStrong}"/></Trigger>
            <Trigger Property="IsPressed" Value="True"><Setter TargetName="Raiz" Property="Background" Value="{DynamicResource AccentStrong}"/></Trigger>
            <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Raiz" Property="BorderBrush" Value="{DynamicResource Ink}"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.45"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="BotaoPerigoso" TargetType="Button">
    <Setter Property="Background" Value="{DynamicResource Danger}"/>
    <Setter Property="Foreground" Value="{DynamicResource OnCrit}"/>
    <Setter Property="BorderBrush" Value="Transparent"/>
    <Setter Property="BorderThickness" Value="2"/>
    <Setter Property="Padding" Value="14,6"/>
    <Setter Property="FontWeight" Value="SemiBold"/>
    <Setter Property="FontSize" Value="{DynamicResource FSBody}"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="Button">
          <Border x:Name="Raiz" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                  BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" RecognizesAccessKey="True"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Raiz" Property="Opacity" Value="0.88"/></Trigger>
            <Trigger Property="IsPressed" Value="True"><Setter TargetName="Raiz" Property="Opacity" Value="0.75"/></Trigger>
            <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Raiz" Property="BorderBrush" Value="{DynamicResource Ink}"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.45"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="BotaoSecundario" TargetType="Button">
    <Setter Property="Background" Value="{DynamicResource Panel}"/>
    <Setter Property="Foreground" Value="{DynamicResource Ink}"/>
    <Setter Property="BorderBrush" Value="{DynamicResource BorderCtl}"/>
    <Setter Property="BorderThickness" Value="1"/>
    <Setter Property="Padding" Value="12,6"/>
    <Setter Property="FontSize" Value="{DynamicResource FSBody}"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="Button">
          <Border x:Name="Raiz" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                  BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" RecognizesAccessKey="True"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True">
              <Setter TargetName="Raiz" Property="Background" Value="{DynamicResource PanelDark}"/>
              <Setter TargetName="Raiz" Property="BorderBrush" Value="{DynamicResource Accent}"/>
            </Trigger>
            <Trigger Property="IsPressed" Value="True"><Setter TargetName="Raiz" Property="Background" Value="{DynamicResource AccentSoft}"/></Trigger>
            <Trigger Property="IsKeyboardFocused" Value="True">
              <Setter TargetName="Raiz" Property="BorderBrush" Value="{DynamicResource Accent}"/>
              <Setter TargetName="Raiz" Property="BorderThickness" Value="2"/>
            </Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.45"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <!-- Chip de categoria (filtro do catálogo): pílula; selecionado em Accent com texto AccentInk. -->
  <Style x:Key="ChipCategoria" TargetType="ListBoxItem">
    <Setter Property="AutomationProperties.Name" Value="{Binding NomeAcessivel}"/>
    <Setter Property="Foreground" Value="{DynamicResource Ink}"/>
    <Setter Property="Margin" Value="0,0,6,6"/>
    <Setter Property="Padding" Value="12,4"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ListBoxItem">
          <Border x:Name="Raiz" Background="{DynamicResource Panel}" BorderBrush="{DynamicResource BorderCtl}"
                  BorderThickness="1" CornerRadius="15" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
            <ContentPresenter VerticalAlignment="Center"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True">
              <Setter TargetName="Raiz" Property="Background" Value="{DynamicResource PanelDark}"/>
              <Setter TargetName="Raiz" Property="BorderBrush" Value="{DynamicResource Accent}"/>
            </Trigger>
            <Trigger Property="IsSelected" Value="True">
              <Setter TargetName="Raiz" Property="Background" Value="{DynamicResource Accent}"/>
              <Setter TargetName="Raiz" Property="BorderBrush" Value="{DynamicResource Accent}"/>
              <Setter Property="Foreground" Value="{DynamicResource AccentInk}"/>
            </Trigger>
            <!-- Foco por último: o chip selecionado também mostra o anel de foco. -->
            <Trigger Property="IsKeyboardFocused" Value="True">
              <Setter TargetName="Raiz" Property="BorderBrush" Value="{DynamicResource Ink}"/>
              <Setter TargetName="Raiz" Property="BorderThickness" Value="2"/>
            </Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="Cartao" TargetType="Border">
    <Setter Property="Background" Value="{DynamicResource Panel}"/>
    <Setter Property="BorderBrush" Value="{DynamicResource Border}"/>
    <Setter Property="BorderThickness" Value="1"/>
    <Setter Property="CornerRadius" Value="8"/>
    <Setter Property="Padding" Value="12"/>
    <!-- Sombra só no tema claro; no escuro a borda faz o trabalho (recurso CartaoEfeito, ver Set-GuiTokens). -->
    <Setter Property="Effect" Value="{DynamicResource CartaoEfeito}"/>
  </Style>
</ResourceDictionary>
'@

# ----------------------------------------------------------------------------
# XAML da janela principal (cores e fontes via DynamicResource: tema e fonte ao vivo)
# ----------------------------------------------------------------------------
$script:GuiXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Script Supremo de Manutenção" Height="800" Width="1280" WindowStartupLocation="CenterScreen" Background="{DynamicResource Bg}" FontFamily="Google Sans, Segoe UI">
  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="52"/>
      <RowDefinition Height="*"/>
    </Grid.RowDefinitions>

    <!-- 0: barra superior (marca, busca global, administrador, tema, personalizar) -->
    <Border Grid.Row="0" Background="{DynamicResource BarraBg}" BorderBrush="{DynamicResource BarraBorder}" BorderThickness="0,0,0,1">
      <Grid Margin="20,0">
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="Auto"/>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="Auto"/>
          <ColumnDefinition Width="Auto"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <StackPanel Grid.Column="0" Orientation="Horizontal" VerticalAlignment="Center">
          <Border Width="28" Height="28" CornerRadius="8" Background="{DynamicResource Accent}">
            <TextBlock Text="S" Foreground="{DynamicResource AccentInk}" FontSize="15" FontWeight="Bold" HorizontalAlignment="Center" VerticalAlignment="Center"/>
          </Border>
          <StackPanel Margin="10,0,0,0" VerticalAlignment="Center">
            <TextBlock Text="COLÉGIO MUNDO DO SABER" Style="{DynamicResource RotuloCaps}" Foreground="{DynamicResource BarraMuted}" Margin="0"/>
            <TextBlock Text="Script Supremo" Foreground="{DynamicResource BarraInk}" FontSize="16" FontWeight="Bold" Margin="0,-1,0,0"/>
          </StackPanel>
        </StackPanel>
        <Grid Grid.Column="1" Margin="28,0" MaxWidth="560" VerticalAlignment="Center">
          <TextBox x:Name="TxtBusca" Height="34" ToolTip="Buscar ação (Ctrl+F)" AutomationProperties.Name="Buscar ação"/>
          <TextBlock x:Name="TxtBuscaDica" Text="Buscar ação (Ctrl+F)" IsHitTestVisible="False" Margin="12,0,12,0" VerticalAlignment="Center"
                     Foreground="{DynamicResource Muted}" FontSize="{DynamicResource FSBody}" TextTrimming="CharacterEllipsis">
            <TextBlock.Style>
              <Style TargetType="TextBlock">
                <Setter Property="Visibility" Value="Collapsed"/>
                <Style.Triggers>
                  <DataTrigger Binding="{Binding Text, ElementName=TxtBusca}" Value="">
                    <Setter Property="Visibility" Value="Visible"/>
                  </DataTrigger>
                </Style.Triggers>
              </Style>
            </TextBlock.Style>
          </TextBlock>
        </Grid>
        <StackPanel Grid.Column="2" Orientation="Horizontal" VerticalAlignment="Center" Margin="0,0,16,0">
          <Ellipse x:Name="PtAdmin" Width="8" Height="8" Fill="{DynamicResource Accent}" VerticalAlignment="Center"/>
          <TextBlock x:Name="TxtAdmin" Margin="6,0,0,0" Foreground="{DynamicResource BarraMuted}" FontSize="{DynamicResource FSCaps}" VerticalAlignment="Center"/>
        </StackPanel>
        <Button x:Name="BtnTema" Grid.Column="3" Content="Tema escuro" Style="{DynamicResource BotaoSecundario}" Padding="12,5" VerticalAlignment="Center"
                ToolTip="Alternar entre tema claro e escuro" AutomationProperties.Name="Alternar tema claro e escuro"/>
        <Button x:Name="BtnPersonalizar" Grid.Column="4" Content="&#9881; Personalizar" Style="{DynamicResource BotaoSecundario}" Padding="12,5" Margin="8,0,0,0" VerticalAlignment="Center"/>
      </Grid>
    </Border>

    <!-- 1: corpo = coluna principal (rola) | coluna lateral fixa (fila, execução e log) -->
    <Grid Grid.Row="1">
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="*"/>
        <ColumnDefinition Width="380"/>
      </Grid.ColumnDefinitions>

      <ScrollViewer x:Name="ScrMain" Grid.Column="0" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
        <StackPanel Margin="20,20,10,20">

          <!-- Rotinas completas (cartões preenchidos em código) -->
          <StackPanel Margin="0,0,0,22">
            <TextBlock Text="Rotinas completas" FontSize="16" FontWeight="Bold"/>
            <TextBlock Text="Um clique adiciona o conjunto inteiro à fila. Ordem alfabética." Foreground="{DynamicResource Muted}"
                       FontSize="{DynamicResource FSCaps}" Margin="0,2,0,10" TextWrapping="Wrap"/>
            <WrapPanel x:Name="PnlCards"/>
          </StackPanel>

          <!-- Catálogo: categorias em chips, lista de ações em linhas -->
          <StackPanel>
            <Grid>
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
              </Grid.ColumnDefinitions>
              <TextBlock Text="Catálogo de ações" FontSize="16" FontWeight="Bold"/>
              <TextBlock x:Name="TxtContagem" Grid.Column="1" Foreground="{DynamicResource Muted}" FontSize="{DynamicResource FSCaps}" VerticalAlignment="Bottom"/>
            </Grid>
            <TextBlock Text="Escolha uma categoria, busque pelo nome e adicione à fila." Foreground="{DynamicResource Muted}"
                       FontSize="{DynamicResource FSCaps}" Margin="0,2,0,10" TextWrapping="Wrap"/>

            <ListBox x:Name="LstCategorias" BorderThickness="0" Background="Transparent" Margin="0,0,0,4"
                     ItemContainerStyle="{DynamicResource ChipCategoria}"
                     ScrollViewer.HorizontalScrollBarVisibility="Disabled" ScrollViewer.VerticalScrollBarVisibility="Disabled">
              <ListBox.ItemsPanel>
                <ItemsPanelTemplate><WrapPanel/></ItemsPanelTemplate>
              </ListBox.ItemsPanel>
              <ListBox.ItemTemplate>
                <DataTemplate>
                  <StackPanel Orientation="Horizontal">
                    <TextBlock Text="{Binding Nome}" FontWeight="Medium" Foreground="{Binding Foreground, RelativeSource={RelativeSource AncestorType=ListBoxItem}}"/>
                    <TextBlock Text="{Binding Contagem}" Opacity="0.75" Margin="6,0,0,0" Foreground="{Binding Foreground, RelativeSource={RelativeSource AncestorType=ListBoxItem}}"/>
                  </StackPanel>
                </DataTemplate>
              </ListBox.ItemTemplate>
            </ListBox>

            <!-- Barra da lista: adicionar/tirar todas as visíveis e contador da fila -->
            <Grid Margin="0,0,0,8">
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
              </Grid.ColumnDefinitions>
              <WrapPanel Grid.Column="0" VerticalAlignment="Center">
                <Button x:Name="BtnMarcarTodas" Content="Adicionar visíveis" Style="{DynamicResource BotaoSecundario}" Padding="10,4" Margin="0,0,6,0"/>
                <Button x:Name="BtnDesmarcarTodas" Content="Tirar visíveis" Style="{DynamicResource BotaoSecundario}" Padding="10,4"/>
              </WrapPanel>
              <TextBlock x:Name="TxtMarcadas" Grid.Column="1" VerticalAlignment="Center" Margin="10,0,0,0" Foreground="{DynamicResource Muted}"/>
            </Grid>

            <Border Background="{DynamicResource Panel}" BorderBrush="{DynamicResource Border}" BorderThickness="1" CornerRadius="8" Padding="4">
              <Grid>
                <!-- Rolagem própria (altura ajustada em código ao espaço da janela): a lista é virtualizada e só desenha as linhas visíveis. -->
                <ListBox x:Name="LstAcoes" BorderThickness="0" Background="Transparent" Height="420"
                         VirtualizingPanel.IsVirtualizing="True" VirtualizingPanel.VirtualizationMode="Recycling"
                         ScrollViewer.HorizontalScrollBarVisibility="Disabled" ScrollViewer.VerticalScrollBarVisibility="Auto">
                  <ListBox.ItemTemplate>
                    <DataTemplate>
                      <Border x:Name="Linha" BorderThickness="3,0,0,0" BorderBrush="Transparent" Padding="8,4,0,4">
                        <Grid>
                          <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="Auto"/>
                            <ColumnDefinition Width="Auto"/>
                          </Grid.ColumnDefinitions>
                          <StackPanel Grid.Column="0" VerticalAlignment="Center">
                            <StackPanel Orientation="Horizontal">
                              <TextBlock Text="{Binding Titulo}" FontWeight="Medium" TextWrapping="Wrap"/>
                              <TextBlock Text="{Binding ResultadoTexto}" Foreground="{Binding ResultadoCor}" FontWeight="Bold" Margin="8,0,0,0"/>
                            </StackPanel>
                            <TextBlock Text="{Binding Acao.Cat}" Foreground="{DynamicResource Muted}" FontSize="{DynamicResource FSCaps}"/>
                          </StackPanel>
                          <Border x:Name="SeloDestr" Grid.Column="1" Visibility="Collapsed" Background="{DynamicResource DangerSoft}" CornerRadius="10"
                                  Padding="8,2" Margin="8,0,0,0" VerticalAlignment="Center">
                            <TextBlock Text="Destrutiva" Foreground="{DynamicResource Danger}" FontSize="{DynamicResource FSCaps}" FontWeight="SemiBold"/>
                          </Border>
                          <Grid Grid.Column="2" MinWidth="118" Margin="10,0,0,0" VerticalAlignment="Center">
                            <Button x:Name="BtnAdd" Content="Adicionar" Style="{DynamicResource BotaoSecundario}" Padding="8,3"
                                    AutomationProperties.Name="{Binding Titulo, StringFormat='Adicionar à fila: {0}'}"/>
                            <Button x:Name="BtnTirar" Content="Tirar da fila" Style="{DynamicResource BotaoPrimario}" Padding="8,3" Visibility="Collapsed"
                                    AutomationProperties.Name="{Binding Titulo, StringFormat='Tirar da fila: {0}'}"/>
                          </Grid>
                        </Grid>
                      </Border>
                      <DataTemplate.Triggers>
                        <DataTrigger Binding="{Binding Marca}" Value="&#x26A0;">
                          <Setter TargetName="SeloDestr" Property="Visibility" Value="Visible"/>
                        </DataTrigger>
                        <DataTrigger Binding="{Binding Marcado}" Value="True">
                          <Setter TargetName="BtnAdd" Property="Visibility" Value="Collapsed"/>
                          <Setter TargetName="BtnTirar" Property="Visibility" Value="Visible"/>
                          <Setter TargetName="Linha" Property="BorderBrush" Value="{DynamicResource Accent}"/>
                        </DataTrigger>
                        <!-- Durante a execução a fila não pode mudar: o código marca a lista com Tag="exec". -->
                        <DataTrigger Binding="{Binding Tag, RelativeSource={RelativeSource AncestorType=ListBox}}" Value="exec">
                          <Setter TargetName="BtnAdd" Property="IsEnabled" Value="False"/>
                          <Setter TargetName="BtnTirar" Property="IsEnabled" Value="False"/>
                        </DataTrigger>
                      </DataTemplate.Triggers>
                    </DataTemplate>
                  </ListBox.ItemTemplate>
                </ListBox>
                <TextBlock x:Name="TxtListaVazia" Visibility="Collapsed" Margin="24" TextAlignment="Center" TextWrapping="Wrap" Foreground="{DynamicResource Muted}"
                           Text="Nenhuma ação encontrada. Limpe a busca ou escolha outra categoria."/>
              </Grid>
            </Border>
          </StackPanel>
        </StackPanel>
      </ScrollViewer>

      <!-- Coluna lateral fixa: fila de execução e andamento/log -->
      <!-- Rola por dentro só se a janela for baixa demais para fila e log juntos; a altura da grade é ajustada em código. -->
      <ScrollViewer x:Name="ScrAside" Grid.Column="1" Margin="10,16,20,16" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
      <Grid x:Name="GrdAside">
        <Grid.RowDefinitions>
          <RowDefinition Height="*" MinHeight="310"/>
          <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <Border Grid.Row="0" Style="{DynamicResource Cartao}" Padding="0">
          <Grid>
            <Grid.RowDefinitions>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="*" MinHeight="56" MaxHeight="128"/>
              <RowDefinition Height="*" MinHeight="70"/>
              <RowDefinition Height="Auto"/>
            </Grid.RowDefinitions>

            <Grid Grid.Row="0" Margin="14,12,14,8">
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
              </Grid.ColumnDefinitions>
              <TextBlock Text="Fila de execução" FontSize="16" FontWeight="Bold" VerticalAlignment="Center"/>
              <Button x:Name="BtnLimparFila" Grid.Column="1" Content="Limpar" Style="{DynamicResource BotaoSecundario}" Padding="10,3" IsEnabled="False"
                      ToolTip="Tirar todas as ações da fila"/>
            </Grid>

            <!-- Itens da fila: altura limitada (rola por dentro) para sobrar espaço ao detalhe e aos parâmetros -->
            <ScrollViewer Grid.Row="1" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
              <StackPanel Margin="14,0,14,6">
                <TextBlock x:Name="TxtFilaVazia" Foreground="{DynamicResource Muted}" TextWrapping="Wrap"
                           Text="Escolha uma rotina ou ações do catálogo. Elas aparecem aqui, com parâmetros e confirmação, antes de rodar."/>
                <TextBlock x:Name="TxtFilaImplicita" Visibility="Collapsed" Foreground="{DynamicResource Muted}" FontSize="{DynamicResource FSCaps}" TextWrapping="Wrap" Margin="0,0,0,6"
                           Text="Nada foi adicionado: Executar roda só a ação selecionada."/>
                <StackPanel x:Name="PnlFila"/>
              </StackPanel>
            </ScrollViewer>

            <ScrollViewer Grid.Row="2" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
              <StackPanel Margin="14,0,14,10">
                <TextBlock x:Name="TxtDetVazio" Foreground="{DynamicResource Muted}" TextWrapping="Wrap" Margin="0,4,0,0"
                           Text="Selecione uma ação no catálogo para ver o que ela faz."/>
                <StackPanel x:Name="BlocoDetalhe" Visibility="Collapsed" Margin="0,4,0,0">
                  <TextBlock Text="AÇÃO SELECIONADA" Style="{DynamicResource RotuloCaps}" Margin="0,0,0,4"/>
                  <TextBlock x:Name="TxtDetTitulo" FontSize="15" FontWeight="SemiBold" TextWrapping="Wrap"/>
                  <TextBlock x:Name="TxtDetCat" Foreground="{DynamicResource Muted}" Margin="0,2,0,0"/>
                  <TextBlock x:Name="TxtDetFunc" Foreground="{DynamicResource Func}" Margin="0,0,0,6"/>
                  <TextBlock x:Name="TxtDetDesc" TextWrapping="Wrap" Margin="0,0,0,8"/>
                  <TextBlock x:Name="TxtDetAviso" Foreground="{DynamicResource Danger}" TextWrapping="Wrap" FontWeight="SemiBold" Margin="0,0,0,8"/>
                  <TextBlock x:Name="TxtParamsDica" Visibility="Collapsed" Foreground="{DynamicResource Muted}" FontSize="{DynamicResource FSCaps}" TextWrapping="Wrap" Margin="0,0,0,6"/>
                  <StackPanel x:Name="BlocoParams">
                    <TextBlock x:Name="TxtParamsTitulo" Text="PARÂMETROS" Style="{DynamicResource RotuloCaps}" Visibility="Collapsed"/>
                    <StackPanel x:Name="PnlParams"/>

                    <TextBlock Text="ARGUMENTOS EXTRAS (AVANÇADO)" Style="{DynamicResource RotuloCaps}"/>
                    <TextBox x:Name="TxtExtra" Height="30"/>
                    <TextBlock x:Name="TxtArgDica" Foreground="{DynamicResource Muted}" FontSize="{DynamicResource FSCaps}" FontStyle="Italic" TextWrapping="Wrap" Margin="0,3,0,0"/>

                    <Button x:Name="BtnVerComando" Content="Ver comando equivalente" Style="{DynamicResource BotaoSecundario}" Margin="0,10,0,0" HorizontalAlignment="Stretch"/>
                  </StackPanel>
                </StackPanel>
              </StackPanel>
            </ScrollViewer>

            <Border Grid.Row="3" BorderBrush="{DynamicResource Border}" BorderThickness="0,1,0,0" Padding="14,8,14,10">
              <StackPanel>
                <Border x:Name="AvisoFila" Visibility="Collapsed" Background="{DynamicResource AvisoSoft}" CornerRadius="6" Padding="10,6" Margin="0,0,0,8">
                  <TextBlock x:Name="TxtAvisoFila" Foreground="{DynamicResource Aviso}" TextWrapping="Wrap" FontSize="{DynamicResource FSCaps}"/>
                </Border>
                <Button x:Name="BtnExecutar" Content="Executar" Style="{DynamicResource BotaoPrimario}" Height="40" IsEnabled="False"/>
                <TextBlock x:Name="TxtAtalhos" Margin="0,6,0,0" Foreground="{DynamicResource Muted}" FontSize="{DynamicResource FSCaps}" TextWrapping="Wrap"
                           Text="Ctrl+F buscar  |  Ctrl+Enter executar  |  Esc fechar"/>
              </StackPanel>
            </Border>
          </Grid>
        </Border>

        <!-- Andamento e log: recolhível; barra de progresso e status ficam sempre visíveis -->
        <Border Grid.Row="1" Style="{DynamicResource Cartao}" Margin="0,12,0,0" Padding="12">
          <Grid>
            <Grid.RowDefinitions>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="Auto"/>
              <RowDefinition Height="*"/>
            </Grid.RowDefinitions>
            <Grid Grid.Row="0">
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
              </Grid.ColumnDefinitions>
              <TextBlock Text="Andamento e log" FontSize="16" FontWeight="Bold" VerticalAlignment="Center"/>
              <Button x:Name="BtnLogToggle" Grid.Column="1" Content="Recolher" Style="{DynamicResource BotaoSecundario}" Padding="10,3"
                      ToolTip="Recolher ou expandir o log"/>
            </Grid>
            <TextBlock x:Name="TxtStatus" Grid.Row="1" Margin="0,6,0,0" Foreground="{DynamicResource Muted}" TextWrapping="Wrap"/>
            <Border Grid.Row="2" Height="6" Margin="0,8,0,0" CornerRadius="3" Background="{DynamicResource PanelDark}">
              <ProgressBar x:Name="PrgExec" Height="6" Visibility="Collapsed" IsIndeterminate="False"
                           Foreground="{DynamicResource Accent}" Background="{DynamicResource PanelDark}" BorderThickness="0"/>
            </Border>
            <Grid x:Name="PnlLog" Grid.Row="3" Margin="0,10,0,0">
              <Grid.RowDefinitions>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="*"/>
              </Grid.RowDefinitions>
              <TextBlock x:Name="TxtLogAviso" Grid.Row="1" Visibility="Collapsed" Foreground="{DynamicResource Muted}" FontSize="{DynamicResource FSCaps}" TextWrapping="Wrap" Margin="0,0,0,4"/>
              <WrapPanel Grid.Row="0" Margin="0,0,0,6">
                <TextBlock Text="Mostrar:" Foreground="{DynamicResource Muted}" VerticalAlignment="Center" Margin="0,0,6,0"/>
                <ComboBox x:Name="CboNivel" Width="92" DisplayMemberPath="Rotulo" Margin="0,0,6,0"/>
                <Button x:Name="BtnCopiarLog" Content="Copiar" Style="{DynamicResource BotaoSecundario}" Padding="8,3" Margin="0,0,6,0"/>
                <Button x:Name="BtnExportarLog" Content="Exportar .txt" Style="{DynamicResource BotaoSecundario}" Padding="8,3"/>
              </WrapPanel>
              <RichTextBox x:Name="TxtLog" Grid.Row="2" Height="150" IsReadOnly="True" IsUndoEnabled="False" IsDocumentEnabled="False" MinHeight="60"
                           Background="{DynamicResource PanelDark}" Foreground="{DynamicResource Ink}" BorderBrush="{DynamicResource BorderCtl}" BorderThickness="1"
                           Padding="6,4" FontSize="{DynamicResource FSLog}"
                           VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
                <RichTextBox.Resources>
                  <Style TargetType="Paragraph"><Setter Property="Margin" Value="0"/></Style>
                </RichTextBox.Resources>
              </RichTextBox>
            </Grid>
          </Grid>
        </Border>
      </Grid>
      </ScrollViewer>
    </Grid>
  </Grid>
</Window>
'@

# ----------------------------------------------------------------------------
# Tema e fonte: tokens e tamanhos aplicados em recursos (janela ou diálogo)
# ----------------------------------------------------------------------------
function Resolve-GuiTemaNome {
    param([string]$Nome)
    if ($Nome -eq 'Automatico') {
        # Segue o Windows: AppsUseLightTheme=1 é modo claro.
        try {
            $v = Get-ItemPropertyValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Name AppsUseLightTheme -ErrorAction Stop
            if ([int]$v -eq 1) { return 'Claro' } else { return 'Escuro' }
        } catch { return 'Escuro' }
    }
    if ($global:GuiTemas.ContainsKey($Nome)) { return $Nome }
    return 'Escuro'
}

function Get-GuiTemaPorNome {
    param([string]$Nome)
    $resolvido = Resolve-GuiTemaNome -Nome $Nome
    $t = @{}
    foreach ($k in $global:GuiTemas[$resolvido].Keys) { $t[$k] = $global:GuiTemas[$resolvido][$k] }
    $t['Nome'] = $resolvido
    return $t
}

function Get-GuiTemaDefault {
    if ($global:GuiTemaAtivo) { return $global:GuiTemaAtivo }
    return (Get-GuiTemaPorNome -Nome 'Escuro')
}

function Set-GuiTokens {
    param($Recursos, $Tema)
    $conv = New-Object System.Windows.Media.BrushConverter
    foreach ($k in $Tema.Keys) {
        if ($k -eq 'Nome') { continue }
        if ($Tema[$k] -isnot [string]) { continue }   # só cores; Sombra (bool) é tratada abaixo
        try { $Recursos[$k] = $conv.ConvertFromString([string]$Tema[$k]) } catch { }
    }
    # Barra superior: sempre no tom Grafite do tema Escuro (texto Branco Polar), nos dois temas.
    # Alto contraste usa o próprio tema. Os valores vêm dos tokens, nunca de hex solto.
    try {
        $barra = if ($Tema['Nome'] -ne 'AltoContraste' -and $global:GuiTemas -and $global:GuiTemas['Escuro']) { $global:GuiTemas['Escuro'] } else { $Tema }
        $Recursos['BarraBg']     = $conv.ConvertFromString([string]$barra['Bg'])
        $Recursos['BarraInk']    = $conv.ConvertFromString([string]$barra['Ink'])
        $Recursos['BarraMuted']  = $conv.ConvertFromString([string]$barra['Muted'])
        $Recursos['BarraBorder'] = $conv.ConvertFromString([string]$barra['Border'])
    } catch {
        # Tema sem alguma chave (ex.: diálogo chamado com tema parcial): a barra fica com as cores herdadas e a janela segue funcionando.
        try { Write-Log "Aviso: tokens da barra superior não aplicados: $($_.Exception.Message)" -Type Warning } catch { Write-Verbose 'Write-Log indisponível neste runspace.' }
    }
    # Sombra do cartão (padrão v2 seção 3.6): leve no claro, nenhuma no escuro e no alto contraste.
    try {
        $ef = New-Object System.Windows.Media.Effects.DropShadowEffect
        $ef.Direction = 270
        $ef.ShadowDepth = 1
        $ef.BlurRadius = 8
        if ($Tema['Sombra']) {
            $ef.Color = [System.Windows.Media.ColorConverter]::ConvertFromString([string]$Tema['Ink'])
            $ef.Opacity = 0.16
        } else {
            $ef.Opacity = 0
        }
        $ef.Freeze()
        $Recursos['CartaoEfeito'] = $ef.psobject.BaseObject   # sem o invólucro PSObject, que o WPF não converte para Effect
    } catch { }
}

function Set-GuiTamanhoFonte {
    param($Recursos, [double]$Tamanho)
    if ($Tamanho -lt 10) { $Tamanho = 13 }
    $Recursos['FSBody']  = $Tamanho
    $Recursos['FSLog']   = [double]([math]::Max(10, $Tamanho - 1))
    $Recursos['FSCaps']  = [double]([math]::Max(10, $Tamanho - 2))
}

# Aplica tema e fonte na janela principal. Devolve o tema efetivo (hashtable com Nome).
function Set-GuiAppearance {
    param($Window, $Prefs)
    $tema = Get-GuiTemaPorNome -Nome $Prefs.Tema
    Set-GuiTokens -Recursos $Window.Resources -Tema $tema
    Set-GuiTamanhoFonte -Recursos $Window.Resources -Tamanho ([double]$Prefs.Fonte)
    return $tema
}

# ----------------------------------------------------------------------------
# Janelas de diálogo (código, sem XAML fixo): mesmo tema e estilos da janela principal
# ----------------------------------------------------------------------------
function New-GuiBotao {
    param($Janela, [string]$Texto, [switch]$Primario, [switch]$Perigoso)
    $b = New-Object System.Windows.Controls.Button
    $b.Content = $Texto
    $b.MinWidth = 96
    $b.Margin = '8,0,0,0'
    $b.Style = $Janela.FindResource($(if ($Perigoso) { 'BotaoPerigoso' } elseif ($Primario) { 'BotaoPrimario' } else { 'BotaoSecundario' }))
    return $b
}

function New-GuiJanela {
    param([string]$Titulo, [int]$Largura = 520, [int]$Altura = 400, $Tema, $Dono = $null)
    if (-not $Tema) { $Tema = Get-GuiTemaDefault }
    $win = New-Object System.Windows.Window
    $win.Title = $Titulo
    $win.Width = $Largura
    $win.Height = $Altura
    $win.MinWidth = 360
    $win.MinHeight = 220
    $win.ResizeMode = 'CanResizeWithGrip'
    $win.FontFamily = New-Object System.Windows.Media.FontFamily($(if ($global:GuiTokensV2) { $global:GuiTokensV2.Fonte } else { 'Google Sans, Segoe UI' }))
    if ($Dono) {
        $win.Owner = $Dono
        $win.WindowStartupLocation = 'CenterOwner'
    } else {
        $win.WindowStartupLocation = 'CenterScreen'
    }
    [void]$win.Resources.MergedDictionaries.Add([System.Windows.Markup.XamlReader]::Parse($global:GuiEstilosXaml))
    Set-GuiTokens -Recursos $win.Resources -Tema $Tema
    if ($Dono -and $Dono.Resources.Contains('FSBody')) {
        foreach ($k in 'FSBody','FSLog','FSCaps') { $win.Resources[$k] = $Dono.Resources[$k] }
    } else {
        Set-GuiTamanhoFonte -Recursos $win.Resources -Tamanho 13
    }
    $win.SetResourceReference([System.Windows.Window]::BackgroundProperty, 'Bg')
    return $win
}

# Componente único de checkbox do GUI: usado nas janelas de seleção, nos parâmetros "sim/não"
# e (via GuiAcaoItemV2, no DataTemplate da lista de ações) em todas as listas.
function New-GuiCheckBox {
    param([string]$Texto = '', [bool]$Marcado = $false)
    $cb = New-Object System.Windows.Controls.CheckBox
    $cb.Content = $Texto
    $cb.IsChecked = $Marcado
    $cb.Margin = '0,4'
    $cb.TextWrapping = 'Wrap'
    return $cb
}

# Item da lista de ações (classe .NET para o binding TwoWay do CheckBox e a atualização da marca ✓/✗).
# Add-Type só roda uma vez por sessão.
# O nome leva sufixo de versão (V2): uma sessão que já carregou a classe antiga (sem NomeAcessivel) não a reaproveita.
if (-not ('GuiAcaoItemV2' -as [type])) {
    Add-Type -TypeDefinition @'
using System.ComponentModel;
public class GuiAcaoItemV2 : INotifyPropertyChanged {
    private bool _marcado;
    private string _marca = "", _titulo = "", _cor = "", _resultado = "", _resultadoCor = "";
    public object Acao { get; set; }
    public event PropertyChangedEventHandler PropertyChanged;
    private void Avisar(string nome) {
        var h = PropertyChanged;
        if (h != null) h(this, new PropertyChangedEventArgs(nome));
    }
    public bool Marcado { get { return _marcado; } set { if (_marcado != value) { _marcado = value; Avisar("Marcado"); } } }
    public string Marca { get { return _marca; } set { _marca = value; Avisar("Marca"); Avisar("NomeAcessivel"); } }
    public string Titulo { get { return _titulo; } set { _titulo = value; Avisar("Titulo"); Avisar("NomeAcessivel"); } }
    // Nome para leitores de tela: o título, com ", Destrutiva" quando a marca é o aviso (U+26A0).
    public string NomeAcessivel { get { return _titulo + (_marca == "\u26A0" ? ", Destrutiva" : ""); } }
    public string Cor { get { return _cor; } set { _cor = value; Avisar("Cor"); } }
    // Resultado: "" (ainda não executada), "exec" (em execução), "ok" (✓) ou "erro" (✗).
    public string ResultadoTexto {
        get {
            if (_resultado == "ok") return "✓";
            if (_resultado == "erro") return "✗";
            if (_resultado == "exec") return "…";
            return "";
        }
    }
    public string ResultadoCor { get { return _resultadoCor; } }
    public string Estado { get { return _resultado; } }
    public void Definir(string resultado, string cor) {
        _resultado = resultado ?? "";
        _resultadoCor = cor ?? "";
        Avisar("ResultadoTexto");
        Avisar("ResultadoCor");
    }
}
'@
}

# Substitui Show-CheckboxPicker no runspace de fundo (ver New-GuiWorkerRunspace).
# Itens: @{ Texto; Valor; Marcado }. Devolve os itens marcados ou $null se cancelar.
function Show-GuiCheckboxPicker {
    [CmdletBinding()]
    param([string]$Titulo = 'Escolha os itens', [object[]]$Itens)
    $tema = Get-GuiTemaDefault
    $win = New-GuiJanela -Titulo $Titulo -Largura 660 -Altura 620 -Tema $tema

    $raiz = New-Object System.Windows.Controls.Grid
    $raiz.Margin = '16'
    foreach ($h in 'Auto','*','Auto') {
        $rd = New-Object System.Windows.Controls.RowDefinition
        $rd.Height = if ($h -eq '*') { New-Object System.Windows.GridLength(1, [System.Windows.GridUnitType]::Star) } else { 'Auto' }
        [void]$raiz.RowDefinitions.Add($rd)
    }

    $cabecalho = New-Object System.Windows.Controls.StackPanel
    $lblTitulo = New-Object System.Windows.Controls.TextBlock
    $lblTitulo.Text = $Titulo
    $lblTitulo.FontSize = 16
    $lblTitulo.FontWeight = 'SemiBold'
    $lblTitulo.TextWrapping = 'Wrap'
    $lblContador = New-Object System.Windows.Controls.TextBlock
    $lblContador.Foreground = $win.FindResource('Muted')
    $lblContador.Margin = '0,4,0,8'
    [void]$cabecalho.Children.Add($lblTitulo)
    [void]$cabecalho.Children.Add($lblContador)
    [System.Windows.Controls.Grid]::SetRow($cabecalho, 0)
    [void]$raiz.Children.Add($cabecalho)

    $scroll = New-Object System.Windows.Controls.ScrollViewer
    $scroll.VerticalScrollBarVisibility = 'Auto'
    $painel = New-Object System.Windows.Controls.StackPanel
    $scroll.Content = $painel
    [System.Windows.Controls.Grid]::SetRow($scroll, 1)
    [void]$raiz.Children.Add($scroll)

    # Todas as opções começam DESMARCADAS. Itens que o sistema sugere ganham a marca "(sugerido)" no texto.
    $checks = New-Object System.Collections.Generic.List[object]
    foreach ($item in $Itens) {
        $texto = [string]$item.Texto
        if ($item.Marcado) { $texto = "$texto  (sugerido)" }
        $cb = New-GuiCheckBox -Texto $texto
        [void]$painel.Children.Add($cb)
        $checks.Add([pscustomobject]@{ Caixa = $cb; Item = $item })
    }

    $atualizarContador = {
        try {
            $n = @($checks | Where-Object { $_.Caixa.IsChecked -eq $true }).Count
            $lblContador.Text = "$n de $($checks.Count) marcado(s)"
        } catch { Show-GuiHandlerError -Contexto 'Contador da seleção' -ErroObj $_ }
    }.GetNewClosure()
    foreach ($c in $checks) {
        $c.Caixa.Add_Click({ param($s, $e) try { & $atualizarContador } catch { Show-GuiHandlerError -Contexto 'Marcar item' -ErroObj $_ } }.GetNewClosure())
    }
    & $atualizarContador

    $rodape = New-Object System.Windows.Controls.StackPanel
    $rodape.Orientation = 'Horizontal'
    $rodape.HorizontalAlignment = 'Right'
    $rodape.Margin = '0,12,0,0'
    $bMarcar    = New-GuiBotao -Janela $win -Texto 'Marcar todos'
    $bDesmarcar = New-GuiBotao -Janela $win -Texto 'Desmarcar todos'
    $bCancelar  = New-GuiBotao -Janela $win -Texto 'Cancelar'
    $bOk        = New-GuiBotao -Janela $win -Texto 'Aplicar aos marcados' -Primario
    foreach ($b in $bMarcar, $bDesmarcar, $bCancelar, $bOk) { [void]$rodape.Children.Add($b) }
    [System.Windows.Controls.Grid]::SetRow($rodape, 2)
    [void]$raiz.Children.Add($rodape)

    $resultado = @{ Ok = $false; Itens = @() }
    $bMarcar.Add_Click({ param($s, $e)
        try { foreach ($c in $checks) { $c.Caixa.IsChecked = $true }; & $atualizarContador }
        catch { Show-GuiHandlerError -Contexto 'Marcar todos' -ErroObj $_ }
    }.GetNewClosure())
    $bDesmarcar.Add_Click({ param($s, $e)
        try { foreach ($c in $checks) { $c.Caixa.IsChecked = $false }; & $atualizarContador }
        catch { Show-GuiHandlerError -Contexto 'Desmarcar todos' -ErroObj $_ }
    }.GetNewClosure())
    $bOk.Add_Click({ param($s, $e)
        try {
            $resultado.Itens = @($checks | Where-Object { $_.Caixa.IsChecked -eq $true } | ForEach-Object { $_.Item })
            $resultado.Ok = $true
            $win.Close()
        } catch { Show-GuiHandlerError -Contexto 'Aplicar seleção' -ErroObj $_ }
    }.GetNewClosure())
    $bCancelar.Add_Click({ param($s, $e)
        try { $win.Close() } catch { Show-GuiHandlerError -Contexto 'Cancelar seleção' -ErroObj $_ }
    }.GetNewClosure())

    $win.Content = $raiz
    [void]$win.ShowDialog()
    if (-not $resultado.Ok) { return $null }
    return @($resultado.Itens)
}

# Janela de confirmação com resumo. Devolve $true se o usuário confirmar.
function Show-GuiConfirmacao {
    param([string]$Titulo, [string]$Texto, [string]$TextoBotao = 'Executar', [bool]$Perigosa = $false, $Tema, $Dono = $null)
    if (-not $Tema) { $Tema = Get-GuiTemaDefault }
    $win = New-GuiJanela -Titulo $Titulo -Largura 560 -Altura 480 -Tema $Tema -Dono $Dono

    $raiz = New-Object System.Windows.Controls.Grid
    $raiz.Margin = '18'
    foreach ($h in '*','Auto') {
        $rd = New-Object System.Windows.Controls.RowDefinition
        $rd.Height = if ($h -eq '*') { New-Object System.Windows.GridLength(1, [System.Windows.GridUnitType]::Star) } else { 'Auto' }
        [void]$raiz.RowDefinitions.Add($rd)
    }
    $scroll = New-Object System.Windows.Controls.ScrollViewer
    $scroll.VerticalScrollBarVisibility = 'Auto'
    $lbl = New-Object System.Windows.Controls.TextBlock
    $lbl.Text = $Texto
    $lbl.TextWrapping = 'Wrap'
    $scroll.Content = $lbl
    [void]$raiz.Children.Add($scroll)

    $rodape = New-Object System.Windows.Controls.StackPanel
    $rodape.Orientation = 'Horizontal'
    $rodape.HorizontalAlignment = 'Right'
    $rodape.Margin = '0,14,0,0'
    $bCancelar = New-GuiBotao -Janela $win -Texto 'Cancelar'
    $bCancelar.IsCancel = $true
    $bOk = New-GuiBotao -Janela $win -Texto $TextoBotao -Primario -Perigoso:$Perigosa
    $bOk.IsDefault = $true
    [void]$rodape.Children.Add($bCancelar)
    [void]$rodape.Children.Add($bOk)
    [System.Windows.Controls.Grid]::SetRow($rodape, 1)
    [void]$raiz.Children.Add($rodape)

    $resultado = @{ Ok = $false }
    $bOk.Add_Click({ param($s, $e)
        try { $resultado.Ok = $true; $win.Close() } catch { Show-GuiHandlerError -Contexto 'Confirmar' -ErroObj $_ }
    }.GetNewClosure())
    $bCancelar.Add_Click({ param($s, $e)
        try { $win.Close() } catch { Show-GuiHandlerError -Contexto 'Cancelar' -ErroObj $_ }
    }.GetNewClosure())

    $win.Content = $raiz
    [void]$win.ShowDialog()
    return [bool]$resultado.Ok
}

# Entrada de um valor: texto normal ou senha mascarada. Cancelar devolve vazio.
# Senha: devolve SecureString, nunca gravada em arquivo nem em log.
function Read-GuiEntrada {
    param([string]$Prompt = '', [switch]$Secreta, [string]$Titulo = 'Informe o valor', $Dono = $null)
    $win = New-GuiJanela -Titulo $Titulo -Largura 480 -Altura 230 -Tema (Get-GuiTemaDefault) -Dono $Dono

    $raiz = New-Object System.Windows.Controls.Grid
    $raiz.Margin = '18'
    foreach ($h in 'Auto','*','Auto') {
        $rd = New-Object System.Windows.Controls.RowDefinition
        $rd.Height = if ($h -eq '*') { New-Object System.Windows.GridLength(1, [System.Windows.GridUnitType]::Star) } else { 'Auto' }
        [void]$raiz.RowDefinitions.Add($rd)
    }
    $lbl = New-Object System.Windows.Controls.TextBlock
    $lbl.Text = if ($Prompt) { $Prompt } else { 'Digite o valor:' }
    $lbl.TextWrapping = 'Wrap'
    $lbl.Margin = '0,0,0,10'
    [System.Windows.Controls.Grid]::SetRow($lbl, 0)
    [void]$raiz.Children.Add($lbl)

    if ($Secreta) {
        $campo = New-Object System.Windows.Controls.PasswordBox
    } else {
        $campo = New-Object System.Windows.Controls.TextBox
    }
    $campo.VerticalAlignment = 'Top'
    [System.Windows.Controls.Grid]::SetRow($campo, 1)
    [void]$raiz.Children.Add($campo)

    $rodape = New-Object System.Windows.Controls.StackPanel
    $rodape.Orientation = 'Horizontal'
    $rodape.HorizontalAlignment = 'Right'
    $rodape.Margin = '0,12,0,0'
    $bCancelar = New-GuiBotao -Janela $win -Texto 'Cancelar'
    $bCancelar.IsCancel = $true
    $bOk = New-GuiBotao -Janela $win -Texto 'OK' -Primario
    $bOk.IsDefault = $true
    [void]$rodape.Children.Add($bCancelar)
    [void]$rodape.Children.Add($bOk)
    [System.Windows.Controls.Grid]::SetRow($rodape, 2)
    [void]$raiz.Children.Add($rodape)

    $resultado = @{ Ok = $false }
    $bOk.Add_Click({ param($s, $e)
        try { $resultado.Ok = $true; $win.Close() } catch { Show-GuiHandlerError -Contexto 'Confirmar entrada' -ErroObj $_ }
    }.GetNewClosure())
    $bCancelar.Add_Click({ param($s, $e)
        try { $win.Close() } catch { Show-GuiHandlerError -Contexto 'Cancelar entrada' -ErroObj $_ }
    }.GetNewClosure())
    $win.Add_Loaded({ param($s, $e) try { [void]$campo.Focus() } catch { } }.GetNewClosure())

    $win.Content = $raiz
    [void]$win.ShowDialog()
    if ($Secreta) {
        if (-not $resultado.Ok) { return (New-Object System.Security.SecureString) }
        return $campo.SecurePassword
    }
    if (-not $resultado.Ok) { return '' }
    return [string]$campo.Text
}

# Substitui Read-Host no runspace de fundo (que não tem console). Perguntas "(s/n)"
# viram Sim/Não; pedidos de senha viram janela mascarada; o resto vira janela de texto.
function Read-GuiHost {
    param([Parameter(Position = 0)][string]$Prompt, [switch]$AsSecureString)
    if ($Prompt -match '\(s/n\)\s*$') {
        $pergunta = $Prompt -replace '\s*\(s/n\)\s*$', ''
        $r = [System.Windows.MessageBox]::Show($pergunta, 'Confirmação', 'YesNo', 'Question')
        if ($r -eq 'Yes') { return 's' } else { return 'n' }
    }
    if ($AsSecureString) { return (Read-GuiEntrada -Prompt $Prompt -Secreta -Titulo 'Senha') }
    return (Read-GuiEntrada -Prompt $Prompt -Titulo 'Informe o valor')
}

# ----------------------------------------------------------------------------
# Tratamento de erro dos manipuladores: log + aviso visível, sem derrubar o Dispatcher
# ----------------------------------------------------------------------------
function Show-GuiHandlerError {
    param($Contexto, $ErroObj)
    try { Write-Log "ERRO na GUI ($Contexto): $($ErroObj.Exception.Message)" -Type Error } catch { }
    try { [System.Windows.MessageBox]::Show("Ocorreu um erro em '$Contexto':`n`n$($ErroObj.Exception.Message)", 'Erro', 'OK', 'Error') | Out-Null } catch { }
}

# Prévia em texto do comando equivalente. Parâmetros de senha aparecem como <oculta>.
function ConvertTo-GuiCommandPreview {
    param([string]$FuncName, [hashtable]$Splat, [string[]]$Extra, [string[]]$Senhas = @())
    $escapar = { param($s) "'" + ([string]$s -replace "'", "''") + "'" }
    $partes = New-Object System.Collections.Generic.List[string]
    $partes.Add($FuncName)
    foreach ($k in $Splat.Keys) {
        $v = $Splat[$k]
        if ($Senhas -contains $k) { $partes.Add("-$k '<oculta>'"); continue }
        if ($v -is [bool]) {
            if ($v) { $partes.Add("-$k") }
        } elseif ($v -is [array]) {
            $itens = @($v | ForEach-Object { & $escapar $_ }) -join ', '
            $partes.Add("-$k @($itens)")
        } else {
            $partes.Add("-$k " + (& $escapar $v))
        }
    }
    if ($Extra -and $Extra.Count) { $partes.AddRange([string[]]$Extra) }
    return ($partes -join ' ')
}

# ----------------------------------------------------------------------------
# Janela de preferências (modal). Devolve $true se salvou.
# ----------------------------------------------------------------------------
function Show-GuiPreferences {
    param($Owner, $Prefs, $Catalogo)
    $tema = Get-GuiTemaPorNome -Nome $Prefs.Tema
    $win = New-GuiJanela -Titulo 'Personalizar' -Largura 420 -Altura 560 -Tema $tema -Dono $Owner

    $scroll = New-Object System.Windows.Controls.ScrollViewer
    $scroll.VerticalScrollBarVisibility = 'Auto'
    $painel = New-Object System.Windows.Controls.StackPanel
    $painel.Margin = '18'
    $scroll.Content = $painel

    $rotulo = {
        param([string]$t)
        $x = New-Object System.Windows.Controls.TextBlock
        $x.Text = $t; $x.FontWeight = 'SemiBold'; $x.Margin = '0,10,0,4'
        [void]$painel.Children.Add($x)
    }
    # Itens na ordem alfabética dos rótulos; o valor interno fica na mesma posição.
    $temaRotulos = @('Alto contraste','Automático (segue o Windows)','Claro','Escuro')
    $temaValores = @('AltoContraste','Automatico','Claro','Escuro')
    & $rotulo 'Tema'
    $cboTema = New-Object System.Windows.Controls.ComboBox
    foreach ($r in $temaRotulos) { [void]$cboTema.Items.Add($r) }
    [void]$painel.Children.Add($cboTema)

    & $rotulo 'Tamanho da fonte'
    $cboFonte = New-Object System.Windows.Controls.ComboBox
    foreach ($r in 'Pequeno','Médio','Grande') { [void]$cboFonte.Items.Add($r) }
    [void]$painel.Children.Add($cboFonte)

    $chkConfirmar = New-Object System.Windows.Controls.CheckBox
    $chkConfirmar.Content = 'Confirmar antes de ações destrutivas'
    $chkAutoScroll = New-Object System.Windows.Controls.CheckBox
    $chkAutoScroll.Content = 'Rolar o log automaticamente'
    $chkOcultarDestr = New-Object System.Windows.Controls.CheckBox
    $chkOcultarDestr.Content = 'Ocultar ações destrutivas da lista'
    $chkConfirmar.Margin = '0,10,0,2'
    [void]$painel.Children.Add($chkConfirmar)
    [void]$painel.Children.Add($chkAutoScroll)
    [void]$painel.Children.Add($chkOcultarDestr)

    & $rotulo 'Ocultar categorias inteiras'
    $chksCategorias = @{}
    $categoriasOcultasAtuais = @($Prefs.CategoriasOcultas)
    if ($Catalogo) {
        foreach ($cat in (@($Catalogo | ForEach-Object { [string]$_.Cat } | Where-Object { $_ } | Group-Object | ForEach-Object { $_.Name }) | Sort-Object)) {
            $chk = New-Object System.Windows.Controls.CheckBox
            $chk.Content = $cat
            $chk.IsChecked = ($categoriasOcultasAtuais -contains $cat)
            [void]$painel.Children.Add($chk)
            $chksCategorias[$cat] = $chk
        }
    }

    $idxTema = [array]::IndexOf($temaValores, [string]$Prefs.Tema)
    if ($idxTema -lt 0) { $idxTema = [array]::IndexOf($temaValores, 'Automatico') }
    $cboTema.SelectedIndex  = $idxTema
    $cboFonte.SelectedIndex = switch ([int]$Prefs.Fonte) { 12 {0} 16 {2} default {1} }
    $chkConfirmar.IsChecked    = [bool]$Prefs.ConfirmarDestrutivas
    $chkAutoScroll.IsChecked   = [bool]$Prefs.AutoScrollLog
    $chkOcultarDestr.IsChecked = [bool]$Prefs.OcultarDestrutivas

    $rodape = New-Object System.Windows.Controls.StackPanel
    $rodape.Orientation = 'Horizontal'
    $rodape.HorizontalAlignment = 'Right'
    $rodape.Margin = '0,18,0,0'
    $btnCancelar = New-GuiBotao -Janela $win -Texto 'Cancelar'
    $btnOk = New-GuiBotao -Janela $win -Texto 'Salvar' -Primario
    [void]$rodape.Children.Add($btnCancelar)
    [void]$rodape.Children.Add($btnOk)
    [void]$painel.Children.Add($rodape)

    $result = @{ Salvou = $false }
    $btnOk.Add_Click({ param($s, $e)
        try {
            $Prefs.Tema = $temaValores[$cboTema.SelectedIndex]
            $Prefs.Fonte = switch ($cboFonte.SelectedIndex) { 0 {12} 2 {16} default {14} }
            $Prefs.ConfirmarDestrutivas = [bool]$chkConfirmar.IsChecked
            $Prefs.AutoScrollLog        = [bool]$chkAutoScroll.IsChecked
            $Prefs.OcultarDestrutivas   = [bool]$chkOcultarDestr.IsChecked
            $Prefs.CategoriasOcultas    = @($chksCategorias.Keys | Where-Object { [bool]$chksCategorias[$_].IsChecked })
            $result.Salvou = $true
            $win.Close()
        } catch { Show-GuiHandlerError -Contexto 'Salvar preferências' -ErroObj $_ }
    }.GetNewClosure())
    $btnCancelar.Add_Click({ param($s, $e)
        try { $win.Close() } catch { Show-GuiHandlerError -Contexto 'Cancelar preferências' -ErroObj $_ }
    }.GetNewClosure())

    $win.Content = $scroll
    [void]$win.ShowDialog()
    return $result.Salvou
}

# ----------------------------------------------------------------------------
# Runspace de fundo com as funções do script + globais essenciais.
# Substituições (só neste runspace; o script principal não muda):
#   Read-Host              -> Read-GuiHost (sem console, usa janelas)
#   Show-CheckboxPicker    -> Show-GuiCheckboxPicker (janela de checkbox única, com tema)
# Read-SenhaConfirmada (MaintenanceColegio) usa Read-Host -AsSecureString, então já é coberta.
# ----------------------------------------------------------------------------
function New-GuiSessionState {
    # -Substituicoes: nome da função no runspace -> função local cuja definição a substitui.
    # -Globais: variáveis globais copiadas (as que não existirem são ignoradas).
    param([System.Collections.IDictionary]$Substituicoes = @{}, [string[]]$Globais = @())
    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
    $substituidas = @($Substituicoes.Keys)
    Get-ChildItem Function:\ | Where-Object { $_.Name -match '-' -and $_.Name -notin $substituidas } | ForEach-Object {
        try { $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($_.Name, $_.Definition))) } catch { }
    }
    foreach ($nome in $Substituicoes.Keys) {
        $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($nome, (Get-Item "Function:\$($Substituicoes[$nome])").Definition)))
    }
    foreach ($vn in $Globais) {
        $v = Get-Variable -Name $vn -Scope Global -ErrorAction SilentlyContinue
        if ($v) { $iss.Variables.Add((New-Object System.Management.Automation.Runspaces.SessionStateVariableEntry($vn, $v.Value, ''))) }
    }
    return $iss
}

function New-GuiWorkerRunspace {
    $iss = New-GuiSessionState -Substituicoes ([ordered]@{ 'Read-Host' = 'Read-GuiHost'; 'Show-CheckboxPicker' = 'Show-GuiCheckboxPicker' }) `
                               -Globais 'ScriptConfig','IsWindows11','defaultColors','GuiTemas','GuiEstilosXaml','GuiTokensV2'
    $rs = [runspacefactory]::CreateRunspace($iss)
    $rs.ApartmentState = 'STA'
    $rs.ThreadOptions  = 'ReuseThread'
    $rs.Open()
    return $rs
}

# Script executado no runspace de fundo. Define o tema para os diálogos. A GUI não tem
# modo de simulação: o worker roda sempre de verdade (MaintenanceColegio lê $global:WhatIf
# em Test-ModoSimulacao; fixar em $false evita variável indefinida e valor residual).
$global:GuiWorkerScript = {
    param($FuncName, $Splat, $Extra, $Tema)
    $global:WhatIf = $false
    $WhatIfPreference = $false
    $global:GuiTemaAtivo = $Tema
    # Resultado real da execução, lido pela janela: exceção e código de saída do último comando nativo.
    $global:LASTEXITCODE = 0
    $global:GuiUltimoResultado = [pscustomobject]@{ Excecao = $null; CodigoSaida = 0 }
    try { & $FuncName @Splat @Extra }
    catch {
        $global:GuiUltimoResultado.Excecao = $_.Exception.Message
        Write-Log "ERRO na GUI ao executar $FuncName : $($_.Exception.Message)" -Type Error
    }
    if ($LASTEXITCODE -is [int]) { $global:GuiUltimoResultado.CodigoSaida = $LASTEXITCODE }
}

# ----------------------------------------------------------------------------
# Cartões de status (uma rotina por cartão)
# ----------------------------------------------------------------------------
function New-GuiCard {
    # Cartão de rotina completa: nome, selo Pronta/Na fila, descrição (2 linhas), última execução e o botão
    # que adiciona ou tira a rotina da fila. $AlternarFila recebe a Função; clicar fora do botão abre a ação.
    param([string]$Rotina, [string]$Func, $Registro, $Tema, $Janela, $SelecionarAcao, $Acao = $null, [bool]$NaFila = $false, [bool]$Oculta = $false, $AlternarFila = $null)
    $conv = New-Object System.Windows.Media.BrushConverter
    $card = New-Object System.Windows.Controls.Border
    $card.Style = $Janela.FindResource('Cartao')
    $card.Width = 190
    $card.Margin = '0,0,10,10'
    $card.Cursor = [System.Windows.Input.Cursors]::Hand
    $card.Tag = $Func
    $card.ToolTip = "Abrir a ação: $Func"

    $sp = New-Object System.Windows.Controls.StackPanel

    # Linha do nome + selo (Pronta | Na fila)
    $cab = New-Object System.Windows.Controls.Grid
    foreach ($w in '*', 'Auto') {
        $cd = New-Object System.Windows.Controls.ColumnDefinition
        $cd.Width = if ($w -eq '*') { New-Object System.Windows.GridLength(1, [System.Windows.GridUnitType]::Star) } else { 'Auto' }
        [void]$cab.ColumnDefinitions.Add($cd)
    }
    $t1 = New-Object System.Windows.Controls.TextBlock
    $t1.Text = $Rotina
    $t1.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'Ink')
    $t1.FontSize = 14
    $t1.FontWeight = 'SemiBold'
    $t1.TextTrimming = 'CharacterEllipsis'
    $t1.VerticalAlignment = 'Center'
    [void]$cab.Children.Add($t1)

    $selo = New-Object System.Windows.Controls.Border
    $selo.CornerRadius = '10'   # selo em pílula (padrão v2)
    $selo.Padding = '8,2'
    $selo.Margin = '6,0,0,0'
    $tSelo = New-Object System.Windows.Controls.TextBlock
    $tSelo.FontSize = [double]$Janela.FindResource('FSCaps')
    $tSelo.FontWeight = 'SemiBold'
    $selo.Child = $tSelo   # cor e texto vêm de Set-GuiCardFila, no fim
    [System.Windows.Controls.Grid]::SetColumn($selo, 1)
    [void]$cab.Children.Add($selo)
    [void]$sp.Children.Add($cab)

    # Descrição em até 2 linhas (o texto completo fica na dica)
    $desc = New-Object System.Windows.Controls.TextBlock
    $desc.Text = if ($Acao -and $Acao.Desc) { [string]$Acao.Desc } else { '' }
    $desc.Foreground = $Janela.FindResource('Muted')
    $desc.FontSize = [double]$Janela.FindResource('FSCaps')
    $desc.TextWrapping = 'Wrap'
    $desc.TextTrimming = 'CharacterEllipsis'
    $desc.LineStackingStrategy = 'BlockLineHeight'
    $desc.LineHeight = [double]$Janela.FindResource('FSCaps') * 1.4
    $desc.MaxHeight = $desc.LineHeight * 2
    $desc.Margin = '0,6,0,0'
    if ($desc.Text) { $desc.ToolTip = $desc.Text }
    [void]$sp.Children.Add($desc)

    # Última execução e resultado (cor do nível), como antes
    $t2 = New-Object System.Windows.Controls.TextBlock
    $t2.Foreground = $Janela.FindResource('Muted')
    $t2.FontSize = [double]$Janela.FindResource('FSCaps')
    $t2.TextWrapping = 'Wrap'
    $t2.Margin = '0,6,0,0'
    $t2.MinHeight = [double]$Janela.FindResource('FSCaps') * 1.4 * 2   # duas linhas sempre: os botões dos cartões ficam alinhados
    if ($Registro) {
        [void]$t2.Inlines.Add((New-Object System.Windows.Documents.Run("Última: $($Registro.Quando)")))
        [void]$t2.Inlines.Add((New-Object System.Windows.Documents.LineBreak))
        $res = New-Object System.Windows.Documents.Run
        $res.FontWeight = 'SemiBold'
        switch ([string]$Registro.Resultado) {
            'sucesso' { $res.Text = 'Sucesso'; $res.Foreground = $conv.ConvertFromString([string]$Tema.Sucesso) }
            'aviso'   { $res.Text = 'Aviso';   $res.Foreground = $conv.ConvertFromString([string]$Tema.Aviso) }
            'erro'    { $res.Text = 'Erro';    $res.Foreground = $conv.ConvertFromString([string]$Tema.Danger) }
        }
        if ($res.Text) { [void]$t2.Inlines.Add($res) }
    } else {
        $t2.Text = 'Nunca executada'
    }
    [void]$sp.Children.Add($t2)

    # Botão: adiciona à fila ou tira da fila (rotina oculta nas preferências não pode entrar)
    $btn = New-Object System.Windows.Controls.Button
    $btn.Padding = '8,4'
    $btn.Margin = '0,10,0,0'
    $btn.Add_Click({ param($s, $e)
        try { & $AlternarFila $Func }
        catch { Show-GuiHandlerError -Contexto 'Fila de rotinas' -ErroObj $_ }
    }.GetNewClosure())
    [void]$sp.Children.Add($btn)
    $card.Child = $sp

    # Hover do cartão (clicável): borda em Accent; ao sair volta à borda do estilo.
    $bordaPadrao = $Janela.FindResource('Border')
    $bordaHover  = $Janela.FindResource('Accent')
    $card.Add_MouseEnter({ param($s, $e) try { $s.BorderBrush = $bordaHover } catch { } }.GetNewClosure())
    $card.Add_MouseLeave({ param($s, $e) try { $s.BorderBrush = $bordaPadrao } catch { } }.GetNewClosure())
    $card.Add_MouseLeftButtonUp({ param($s, $e)
        try { & $SelecionarAcao ([string]$s.Tag) }
        catch { Show-GuiHandlerError -Contexto 'Abrir ação pelo cartão' -ErroObj $_ }
    }.GetNewClosure())
    Set-GuiCardFila -Card $card -NaFila $NaFila -Oculta $Oculta -Janela $Janela
    return $card
}

# Atualiza no lugar o selo (Pronta | Na fila) e o botão de um cartão de rotina, sem remontar o cartão
# (o foco do teclado fica onde estava). Estrutura do cartão: [0] cabeçalho (nome, selo), ..., [último] botão.
function Set-GuiCardFila {
    param($Card, [bool]$NaFila, [bool]$Oculta, $Janela, [bool]$Travada = $false)
    $sp = $Card.Child
    $cab = $sp.Children[0]
    $selo = $cab.Children[1]
    $tSelo = $selo.Child
    $btn = $sp.Children[$sp.Children.Count - 1]
    $rotina = [string]$cab.Children[0].Text
    if ($NaFila) {
        $selo.Background = $Janela.FindResource('Accent')
        $tSelo.Foreground = $Janela.FindResource('AccentInk')
        $tSelo.Text = 'Na fila'
    } else {
        $selo.Background = $Janela.FindResource('PanelDark')
        $tSelo.Foreground = $Janela.FindResource('Muted')
        $tSelo.Text = 'Pronta'
    }
    $verbo = if ($NaFila) { 'Tirar da fila' } else { 'Adicionar à fila' }
    $btn.Style = $Janela.FindResource($(if ($NaFila) { 'BotaoPrimario' } else { 'BotaoSecundario' }))
    $btn.Content = $verbo
    $btn.IsEnabled = (-not $Oculta) -and (-not $Travada)
    $btn.ToolTip = if ($Oculta) { 'Esta rotina está oculta nas preferências (Personalizar).' } elseif ($Travada) { 'A fila não pode mudar durante a execução.' } else { $null }
    [System.Windows.Automation.AutomationProperties]::SetName($btn, "${verbo}: $rotina")
}

# ----------------------------------------------------------------------------
# Monta e exibe a janela principal (deve rodar em thread STA).
# ----------------------------------------------------------------------------
function Invoke-MaintenanceGuiWindow {
    # @(): catálogo vazio vira lista vazia (a janela abre com mensagem), nunca $null
    $catalogo = @(Get-GuiActionCatalog | Sort-Object Cat, Titulo)
    $prefs = Get-GuiPrefs

    $window = [Windows.Markup.XamlReader]::Parse($script:GuiXaml)
    # Tamanho mínimo limitado à área útil da tela (já em unidades independentes de DPI): em tela pequena ou com escala alta
    # a janela nunca passa da área de trabalho. O layout vale a partir de ~900 px de largura (2 colunas de cartões).
    $areaMin = [System.Windows.SystemParameters]::WorkArea
    $window.MinWidth  = [Math]::Min(1000, $areaMin.Width)
    $window.MinHeight = [Math]::Min(560, $areaMin.Height)
    $window.Width  = [Math]::Min($window.Width,  $areaMin.Width)
    $window.Height = [Math]::Min($window.Height, $areaMin.Height)
    [void]$window.Resources.MergedDictionaries.Add([System.Windows.Markup.XamlReader]::Parse($global:GuiEstilosXaml))
    $F = { param($n) $window.FindName($n) }
    $pnlCards   = & $F 'PnlCards'
    $txtBusca   = & $F 'TxtBusca'
    $btnPers    = & $F 'BtnPersonalizar'
    $lstCat     = & $F 'LstCategorias'
    $lstAcoes   = & $F 'LstAcoes'
    $detTitulo  = & $F 'TxtDetTitulo'
    $detCat     = & $F 'TxtDetCat'
    $detFunc    = & $F 'TxtDetFunc'
    $detDesc    = & $F 'TxtDetDesc'
    $detAviso   = & $F 'TxtDetAviso'
    $paramsTit  = & $F 'TxtParamsTitulo'
    $pnlParams  = & $F 'PnlParams'
    $txtExtra   = & $F 'TxtExtra'
    $txtArgDica = & $F 'TxtArgDica'
    $btnExec    = & $F 'BtnExecutar'
    $btnVerComando = & $F 'BtnVerComando'
    $prgExec    = & $F 'PrgExec'
    $txtStatus  = & $F 'TxtStatus'
    $cboNivel   = & $F 'CboNivel'
    $txtLog     = & $F 'TxtLog'
    $btnCopiarLog   = & $F 'BtnCopiarLog'
    $btnExportarLog = & $F 'BtnExportarLog'
    $btnMarcarTodas   = & $F 'BtnMarcarTodas'
    $btnDesmarcarTodas = & $F 'BtnDesmarcarTodas'
    $txtMarcadas      = & $F 'TxtMarcadas'
    # Layout novo: barra superior, fila de execução, detalhe da ação e log recolhível.
    $btnTema      = & $F 'BtnTema'
    $txtBuscaDica = & $F 'TxtBuscaDica'
    $txtAdmin     = & $F 'TxtAdmin'
    $ptAdmin      = & $F 'PtAdmin'
    $txtContagem  = & $F 'TxtContagem'
    $txtListaVazia = & $F 'TxtListaVazia'
    $pnlFila      = & $F 'PnlFila'
    $txtFilaVazia = & $F 'TxtFilaVazia'
    $txtFilaImplicita = & $F 'TxtFilaImplicita'
    $btnLimparFila = & $F 'BtnLimparFila'
    $txtDetVazio  = & $F 'TxtDetVazio'
    $blocoDetalhe = & $F 'BlocoDetalhe'
    $blocoParams  = & $F 'BlocoParams'
    $txtParamsDica = & $F 'TxtParamsDica'
    $avisoFila    = & $F 'AvisoFila'
    $txtAvisoFila = & $F 'TxtAvisoFila'
    $btnLogToggle = & $F 'BtnLogToggle'
    $pnlLog       = & $F 'PnlLog'
    $scrMain     = & $F 'ScrMain'
    $scrAside    = & $F 'ScrAside'
    $grdAside    = & $F 'GrdAside'
    $txtLogAviso  = & $F 'TxtLogAviso'

    $tema = Set-GuiAppearance -Window $window -Prefs $prefs

    $versaoTxt = if ($global:ScriptConfig -and $global:ScriptConfig.Version) { " v$($global:ScriptConfig.Version)" } else { '' }
    $window.Title = "Script Supremo de Manutenção$versaoTxt | Colégio Mundo do Saber"
    try {
        $iconPath = Get-GuiAppIconPath -AccentHex $global:GuiTokensV2.Claro.Accent
        if ($iconPath -and (Test-Path -LiteralPath $iconPath)) {
            $bmpIcone = New-Object System.Windows.Media.Imaging.BitmapImage
            $bmpIcone.BeginInit()
            $bmpIcone.CacheOption = 'OnLoad'
            $bmpIcone.UriSource = New-Object System.Uri($iconPath, [System.UriKind]::Absolute)
            $bmpIcone.EndInit()
            $bmpIcone.Freeze()
            $window.Icon = $bmpIcone
        }
    } catch { }

    # Restaura tamanho e posição salvos, com limites mínimos e sem sair da tela.
    if ($prefs.JanelaLargura -and $prefs.JanelaAltura) {
        try {
            $areaUtil = [System.Windows.SystemParameters]::WorkArea
            $window.Width  = [Math]::Max([Math]::Min(1000, $areaUtil.Width), [Math]::Min([double]$prefs.JanelaLargura, $areaUtil.Width))
            $window.Height = [Math]::Max([Math]::Min(560, $areaUtil.Height), [Math]::Min([double]$prefs.JanelaAltura, $areaUtil.Height))
            if ($null -ne $prefs.JanelaX -and $null -ne $prefs.JanelaY) {
                $x = [double]$prefs.JanelaX
                $y = [double]$prefs.JanelaY
                if ($x -ge $areaUtil.Left -and $x -le ($areaUtil.Right - 100) -and $y -ge $areaUtil.Top -and $y -le ($areaUtil.Bottom - 100)) {
                    $window.WindowStartupLocation = 'Manual'
                    $window.Left = $x
                    $window.Top = $y
                }
            }
            if ([bool]$prefs.JanelaMaximizada) { $window.WindowState = 'Maximized' }
        } catch { }
    }

    $st = @{
        Worker=$null; PS=$null; Handle=$null; Cronometro=$null; StatusBase=''
        LogPath=(Get-SupremoLogAtual); LogPos=0; Pendente=''
        Linhas=(New-Object System.Collections.Generic.List[object]); RunInicio=0; FiltroNivel='todos'
        Selecao=$null; Acao=$null; ParamControls=@{}; TemaAtual=$tema; Prefs=$prefs
        # Fila de execução (ações marcadas, em sequência) e contadores do resultado geral
        Fila=(New-Object System.Collections.Generic.List[object]); FilaIdx=0; FilaTotal=0; FilaOk=0; FilaErros=0; FilaAvisos=0; CronometroFila=$null
    }
    # Cartões de status: calculados uma vez por janela a partir do catálogo carregado acima.
    $st.Rotinas = Get-GuiRotinas -Catalogo $catalogo

    # Filtro do log: 'todos' ou um nível
    $filtrosLog = @(
        [pscustomobject]@{ Rotulo='Todos';   Nivel='todos' }
        [pscustomobject]@{ Rotulo='Aviso';   Nivel='aviso' }
        [pscustomobject]@{ Rotulo='Erro';    Nivel='erro' }
        [pscustomobject]@{ Rotulo='Info';    Nivel='info' }
        [pscustomobject]@{ Rotulo='Sucesso'; Nivel='sucesso' }
    )
    foreach ($f in $filtrosLog) { [void]$cboNivel.Items.Add($f) }
    $cboNivel.SelectedIndex = 0

    # Log colorido por nível: o log é um RichTextBox. As linhas seguidas do mesmo nível formam um único Run (cor do nível:
    # erro, aviso, sucesso; info usa a cor do texto); criar um Run/Paragraph por linha custava ~1 ms cada. Os pincéis ficam em cache por cor.
    # Só as últimas $st.LogMax linhas do filtro ficam desenhadas (a lista completa continua em $st.Linhas,
    # no arquivo de log e na exportação). O documento novo é montado fora da tela e trocado de uma vez.
    $st.PincelCache = @{}
    $st.LogMax = 1000
    $st.LogDesenhadas = 0
    $st.ZeroMargem = New-Object System.Windows.Thickness(0)
    $txtLog.Document.PagePadding = New-Object System.Windows.Thickness(0)
    $txtLog.Document.Blocks.Clear()
    $pincelHex = {
        param([string]$Hex)
        if (-not $st.PincelCache.ContainsKey($Hex)) {
            $b = (New-Object System.Windows.Media.BrushConverter).ConvertFromString($Hex)
            $b.Freeze()
            $st.PincelCache[$Hex] = $b
        }
        return $st.PincelCache[$Hex]
    }
    $pincelsNivel = {
        return @{
            erro    = (& $pincelHex ([string]$st.TemaAtual.Danger))
            aviso   = (& $pincelHex ([string]$st.TemaAtual.Aviso))
            sucesso = (& $pincelHex ([string]$st.TemaAtual.Sucesso))
            info    = (& $pincelHex ([string]$st.TemaAtual.Ink))
        }
    }
    # Aviso "mostrando as últimas N" (só aparece quando o filtro tem mais linhas que o limite).
    $avisoLog = {
        param([bool]$Truncado)
        if ($Truncado) {
            $txtLogAviso.Text = "Mostrando só as linhas mais recentes (cerca de $($st.LogMax)). O arquivo de log, o Copiar e o Exportar .txt têm tudo."
            $txtLogAviso.Visibility = 'Visible'
        } else {
            $txtLogAviso.Visibility = 'Collapsed'
        }
    }
    # Converte uma lista de { Nivel; Texto } em Runs (um por sequência de linhas do mesmo nível, linhas separadas por quebra).
    $runsDoLog = {
        param($Itens)
        $pb = & $pincelsNivel
        $runs = New-Object 'System.Collections.Generic.List[System.Windows.Documents.Inline]'
        $buf = New-Object System.Text.StringBuilder
        $atual = $null
        $fechar = {
            $b = $pb[$atual]; if (-not $b) { $b = $pb['info'] }
            $r = [System.Windows.Documents.Run]::new($buf.ToString())
            $r.Foreground = $b
            $runs.Add($r)
            [void]$buf.Clear()
        }
        foreach ($it in $Itens) {
            $nv = [string]$it.Nivel
            if ($null -ne $atual -and $nv -ne $atual) { [void]$buf.Append("`n"); & $fechar }
            elseif ($buf.Length) { [void]$buf.Append("`n") }
            [void]$buf.Append([string]$it.Texto)
            $atual = $nv
        }
        if ($buf.Length) { & $fechar }
        return ,$runs
    }
    # Texto do log no filtro atual, usado em Copiar: todas as linhas do filtro (não só as últimas $st.LogMax da tela), como o Exportar.
    $textoLog = {
        $linhas = foreach ($e in $st.Linhas) {
            if ($st.FiltroNivel -eq 'todos' -or $e.Nivel -eq $st.FiltroNivel) { [string]$e.Texto }
        }
        return (@($linhas) -join "`r`n").TrimEnd()
    }

    # Divide as linhas em parágrafos de no máximo 100 linhas (Tag = quantas linhas tem). Parágrafos pequenos deixam o corte
    # do começo do log tirar um pedaço de cada vez: a tela fica entre ~900 e 1000 linhas, nunca despeja o log inteiro.
    $paragrafosDoLog = {
        param($Itens)
        $lista = New-Object 'System.Collections.Generic.List[System.Windows.Documents.Block]'
        for ($i = 0; $i -lt $Itens.Count; $i += 100) {
            $fatia = $Itens.GetRange($i, [Math]::Min(100, $Itens.Count - $i))
            $par = New-Object System.Windows.Documents.Paragraph
            $par.Margin = $st.ZeroMargem
            $par.Inlines.AddRange((& $runsDoLog $fatia))
            $par.Tag = $fatia.Count
            $lista.Add($par)
        }
        return ,$lista
    }

    # Redesenha o log inteiro (troca de filtro ou de tema), limitado às últimas $st.LogMax linhas do filtro
    $renderLog = {
        $visiveis = New-Object 'System.Collections.Generic.List[object]'
        foreach ($e in $st.Linhas) {
            if ($st.FiltroNivel -eq 'todos' -or $e.Nivel -eq $st.FiltroNivel) { $visiveis.Add($e) }
        }
        $inicio = [Math]::Max(0, $visiveis.Count - $st.LogMax)
        if ($inicio -gt 0) { $visiveis.RemoveRange(0, $inicio) }
        $doc = New-Object System.Windows.Documents.FlowDocument
        $doc.PagePadding = $st.ZeroMargem
        if ($visiveis.Count) { $doc.Blocks.AddRange((& $paragrafosDoLog $visiveis)) }
        $txtLog.Document = $doc
        $st.LogDesenhadas = $visiveis.Count
        & $avisoLog ($inicio -gt 0)
        $txtLog.ScrollToEnd()
    }

    # Adiciona linhas ao log: guarda tudo (para exportar) e mostra as que passam no filtro.
    # Poucas linhas entram como um parágrafo novo no fim; lote grande ou excesso do limite refaz o log inteiro.
    $anexarLog = {
        param([string]$Texto, [string]$Nivel = '')
        $novos = New-Object 'System.Collections.Generic.List[object]'
        foreach ($linha in ($Texto -split "`r?`n")) {
            if ([string]::IsNullOrWhiteSpace($linha)) { continue }
            $nv = if ($Nivel) { $Nivel } else { ConvertTo-GuiNivelLog -Linha $linha }
            $item = [pscustomobject]@{ Nivel = $nv; Texto = $linha }
            $st.Linhas.Add($item)
            if ($st.FiltroNivel -eq 'todos' -or $st.FiltroNivel -eq $nv) { $novos.Add($item) }
        }
        if ($novos.Count) {
            # Cada chamada (um Tick do timer = uma rajada inteira) entra no fim em parágrafos de até 100 linhas (contagem em Tag);
            # parágrafos antigos saem do começo enquanto passar do limite. O custo é proporcional à rajada, não ao log todo.
            $cortou = $false
            if ($novos.Count -gt $st.LogMax) {
                $novos.RemoveRange(0, $novos.Count - $st.LogMax)
                $txtLog.Document.Blocks.Clear()
                $st.LogDesenhadas = 0
                $cortou = $true
            }
            $blocos = $txtLog.Document.Blocks
            $blocos.AddRange((& $paragrafosDoLog $novos))
            $st.LogDesenhadas = $st.LogDesenhadas + $novos.Count
            # Tira do começo um parágrafo (até 100 linhas) por vez, só enquanto passar do limite
            while ($st.LogDesenhadas -gt $st.LogMax -and $blocos.Count -gt 1) {
                $primeiro = $blocos.FirstBlock
                $st.LogDesenhadas = $st.LogDesenhadas - [int]$primeiro.Tag
                [void]$blocos.Remove($primeiro)
                $cortou = $true
            }
            if ($cortou) { & $avisoLog $true }
        }
        if ($st.Prefs.AutoScrollLog) { $txtLog.ScrollToEnd() }
    }

    # Ações ocultas pelas preferências (categoria oculta ou "ocultar destrutivas"): não entram na lista nem na fila.
    # O conjunto é calculado uma vez por mudança de preferências (aqui e ao voltar de Personalizar), não por item a cada tecla.
    $recalcularOcultas = {
        # Where-Object { $_ }: preferência nula vira @($null), e "contém $null" esconderia toda ação sem categoria
        $cats = @($st.Prefs.CategoriasOcultas | Where-Object { $_ })
        $semDestr = [bool]$st.Prefs.OcultarDestrutivas
        $st.Ocultas = @{}
        foreach ($a in $catalogo) {
            $st.Ocultas[[string]$a.Func] = [bool](([string]$a.Cat -and ($cats -contains [string]$a.Cat)) -or ($semDestr -and $a.Destr))
        }
        $st.TotalVisiveis = @($catalogo | Where-Object { -not $st.Ocultas[[string]$_.Func] }).Count
    }
    & $recalcularOcultas
    $acaoOculta = {
        param($a)
        return [bool]$st.Ocultas[[string]$a.Func]
    }

    # Categorias em chips (Todas + distintas, em ordem alfabética, exceto ocultas), cada uma com a contagem de ações.
    # Cada item do ListBox é { Nome; Contagem }; o chip selecionado é o filtro da lista.
    $catAtual = { $i = $lstCat.SelectedItem; if ($i) { [string]$i.Nome } else { '' } }
    $selecionarCategoria = {
        param([string]$Nome)
        foreach ($i in $lstCat.Items) { if ($i.Nome -eq $Nome) { $lstCat.SelectedItem = $i; return $true } }
        return $false
    }
    $preencherCategorias = {
        $sel = & $catAtual
        $visiveis = @($catalogo | Where-Object { -not (& $acaoOculta $_) })
        $lstCat.Items.Clear()
        [void]$lstCat.Items.Add([pscustomobject]@{ Nome = 'Todas'; Contagem = $visiveis.Count; NomeAcessivel = "Todas, $($visiveis.Count) $(if ($visiveis.Count -eq 1) { 'ação' } else { 'ações' })" })
        # Categorias agrupadas sem diferenciar maiúsculas de minúsculas (Group-Object), para não duplicar chips; Cat vazia só aparece em "Todas"
        foreach ($c in (@($catalogo | ForEach-Object { [string]$_.Cat } | Where-Object { $_ } | Group-Object | ForEach-Object { $_.Name }) | Sort-Object)) {
            if (@($st.Prefs.CategoriasOcultas) -contains $c) { continue }
            $qtd = @($visiveis | Where-Object { [string]$_.Cat -eq $c }).Count
            [void]$lstCat.Items.Add([pscustomobject]@{ Nome = $c; Contagem = $qtd; NomeAcessivel = "$c, $qtd $(if ($qtd -eq 1) { 'ação' } else { 'ações' })" })
        }
        $alvo = 'Todas'
        if ($sel) { $alvo = $sel } elseif ($st.Prefs.UltimaCategoria) { $alvo = [string]$st.Prefs.UltimaCategoria }
        if (-not (& $selecionarCategoria $alvo)) { [void](& $selecionarCategoria 'Todas') }
    }
    & $preencherCategorias

    # Rolagem do mouse sobre as listas (que não rolam sozinhas) segue para a coluna principal.
    $repassarRoda = [System.Windows.Input.MouseWheelEventHandler]{
        param($s, $e)
        if (-not $e.Handled -and $s.Parent) {
            $e.Handled = $true
            $ev = New-Object System.Windows.Input.MouseWheelEventArgs($e.MouseDevice, $e.Timestamp, $e.Delta)
            $ev.RoutedEvent = [System.Windows.UIElement]::MouseWheelEvent
            $ev.Source = $s
            ([System.Windows.UIElement]$s.Parent).RaiseEvent($ev)
        }
    }
    # (A lista de ações tem rolagem própria e virtualizada; só os chips repassam a roda.)
    $lstCat.AddHandler([System.Windows.UIElement]::PreviewMouseWheelEvent, $repassarRoda)

    # Filtro da lista de ações (busca + categoria + ocultas)
    # Estado de cada ação (marcada e resultado ✓/✗) guardado por Função, para sobreviver ao filtro.
    # "Marcada" = está na fila de execução.
    $st.Marcados = @{}
    $st.Resultados = @{}
    $st.StatusCache = $null

    # Marca ou desmarca uma ação pela Função (visível ou não) e atualiza fila, cartões e botão.
    $definirMarca = {
        param([string]$Func, [bool]$Valor)
        if ($st.Fila.Count -gt 0) { return }   # durante a execução a fila não muda
        $st.Marcados[$Func] = $Valor
        foreach ($it in $lstAcoes.Items) { if ($it.Acao.Func -eq $Func) { $it.Marcado = $Valor } }
        & $atualizarMarcadas
    }
    $estaMarcada = {
        param([string]$Func)
        foreach ($it in $lstAcoes.Items) { if ($it.Acao.Func -eq $Func) { return [bool]$it.Marcado } }
        return [bool]$st.Marcados[$Func]
    }

    # Fila efetiva: todas as ações marcadas (na ordem do catálogo, mesmo as que o filtro esconde); sem nenhuma
    # marcada, a ação selecionada na lista (execução implícita, como sempre foi).
    $filaEfetiva = {
        foreach ($it in $lstAcoes.Items) { $st.Marcados[$it.Acao.Func] = [bool]$it.Marcado }
        $itens = @($catalogo | Where-Object { $st.Marcados[$_.Func] -and -not (& $acaoOculta $_) })
        $implicita = $false
        if ($itens.Count -eq 0 -and $lstAcoes.SelectedItem) { $itens = @($lstAcoes.SelectedItem.Acao); $implicita = $true }
        return @{ Itens = $itens; Implicita = $implicita; Executando = $false }
    }

    # O que o painel da fila desenha: durante a execução, o que realmente roda ($st.Fila, congelada ao clicar em
    # Executar); fora dela, a fila efetiva (marcadas, ou a ação selecionada).
    $filaVisivel = {
        if ($st.Fila.Count -gt 0) {
            return @{ Itens = @($st.Fila | ForEach-Object { $_.Acao }); Implicita = $false; Executando = $true }
        }
        return (& $filaEfetiva)
    }

    # Foco: depois de remontar a fila, volta ao botão equivalente (mesma ação; se ela saiu, o item que ocupou o lugar).
    $focarBotaoFila = {
        param([string]$Func, [int]$Indice)
        $botoes = @($pnlFila.Children | ForEach-Object { $_.Child.Children | Where-Object { $_ -is [System.Windows.Controls.Button] } })
        if ($botoes.Count -eq 0) { return $false }
        $alvo = $botoes | Where-Object { [string]$_.Tag -eq "fila:$Func" } | Select-Object -First 1
        if (-not $alvo) { $alvo = $botoes[[Math]::Min([Math]::Max($Indice, 0), $botoes.Count - 1)] }
        if ($alvo.IsEnabled) { $pnlFila.UpdateLayout(); return [bool]$alvo.Focus() }
        return $false
    }

    # Desenha a coluna "Fila de execução": itens numerados, resultado ao vivo e botão para tirar da fila.
    # Clicar num item da fila seleciona a ação para ajustar os parâmetros.
    $renderFila = {
        param($fe)
        # Só remonta quando a fila ou o estado dela mudaram (itens, resultado por ação, execução, tema): refiltrar a lista
        # ou trocar a seleção não refazem os itens (uma fila de 20 ações levava 1 a 3 s por remontagem).
        $chave = "$([bool]$fe.Executando)|$([bool]$fe.Implicita)|$($st.TemaAtual.Nome)|$($st.Prefs.Fonte)|" +
            ((@($fe.Itens) | ForEach-Object { $f = [string]$_.Func; $r = $st.Resultados[$f]; "$f=$(if ($r) { $r.Estado })" }) -join ',')
        if ($chave -ceq $st.FilaChave) { return }
        $st.FilaChave = $chave
        # Guarda onde estava o foco do teclado dentro da fila, para devolvê-lo ao fim
        $focoFunc = $null; $focoIdx = 0
        $focado = [System.Windows.Input.Keyboard]::FocusedElement
        if ($focado -is [System.Windows.Controls.Button] -and ([string]$focado.Tag) -like 'fila:*') {
            $focoFunc = ([string]$focado.Tag).Substring(5)
            for ($k = 0; $k -lt $pnlFila.Children.Count; $k++) { if ($pnlFila.Children[$k].Child.Children -contains $focado) { $focoIdx = $k; break } }
        }
        $emExec = [bool]$fe.Executando
        $pnlFila.Children.Clear()
        $itens = @($fe.Itens)
        $txtFilaVazia.Visibility = if ($itens.Count) { 'Collapsed' } else { 'Visible' }
        $txtFilaImplicita.Visibility = if ($fe.Implicita) { 'Visible' } else { 'Collapsed' }
        $cbDefinir = $definirMarca
        $cbLista = $lstAcoes
        $cbSelecionar = $selecionarNaFila
        $impl = [bool]$fe.Implicita
        $n = 0
        foreach ($a in $itens) {
            $n++
            $func = [string]$a.Func
            $linha = New-Object System.Windows.Controls.Border
            $linha.SetResourceReference([System.Windows.Controls.Border]::BackgroundProperty, 'PanelDark')
            $linha.SetResourceReference([System.Windows.Controls.Border]::BorderBrushProperty, 'Border')
            $linha.BorderThickness = '1'
            $linha.CornerRadius = '6'
            $linha.Padding = '8,5,6,5'
            $linha.Margin = '0,0,0,6'
            $linha.Cursor = [System.Windows.Input.Cursors]::Hand
            $linha.ToolTip = 'Clique para ver os detalhes e ajustar os parâmetros desta ação.'
            $g = New-Object System.Windows.Controls.Grid
            foreach ($w in 'Auto', '*', 'Auto', 'Auto') {
                $cd = New-Object System.Windows.Controls.ColumnDefinition
                $cd.Width = if ($w -eq '*') { New-Object System.Windows.GridLength(1, [System.Windows.GridUnitType]::Star) } else { 'Auto' }
                [void]$g.ColumnDefinitions.Add($cd)
            }
            # Número da posição
            $num = New-Object System.Windows.Controls.Border
            $num.Width = 22; $num.Height = 22
            $num.CornerRadius = '11'
            $num.VerticalAlignment = 'Center'
            $num.SetResourceReference([System.Windows.Controls.Border]::BackgroundProperty, 'AccentSoft')
            $tn = New-Object System.Windows.Controls.TextBlock
            $tn.Text = [string]$n
            $tn.FontSize = [double]$window.FindResource('FSCaps')
            $tn.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'Ink')
            $tn.HorizontalAlignment = 'Center'; $tn.VerticalAlignment = 'Center'
            $num.Child = $tn
            [void]$g.Children.Add($num)
            # Título
            $tt = New-Object System.Windows.Controls.TextBlock
            $tt.Text = Get-GuiTituloAcao $a
            # Cor por referência de recurso: TextBlock criado em código, dentro de contêineres ainda soltos, não recebe o estilo implícito.
            $tt.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'Ink')
            $tt.TextWrapping = 'Wrap'
            $tt.VerticalAlignment = 'Center'
            $tt.Margin = '8,0,6,0'
            [System.Windows.Controls.Grid]::SetColumn($tt, 1)
            [void]$g.Children.Add($tt)
            # Resultado da execução (… em andamento, ✓ ou ✗)
            if ($st.Resultados.ContainsKey($func)) {
                $res = $st.Resultados[$func]
                $tr = New-Object System.Windows.Controls.TextBlock
                $tr.Text = switch ([string]$res.Estado) { 'ok' { [string][char]0x2713 } 'erro' { [string][char]0x2717 } 'exec' { [string][char]0x2026 } default { '' } }
                $tr.FontWeight = 'Bold'
                $tr.VerticalAlignment = 'Center'
                $tr.Margin = '0,0,6,0'
                if ($res.Cor) { $tr.Foreground = & $pincelHex ([string]$res.Cor) }
                [System.Windows.Controls.Grid]::SetColumn($tr, 2)
                [void]$g.Children.Add($tr)
            }
            # Tirar da fila
            $bx = New-Object System.Windows.Controls.Button
            $bx.Style = $window.FindResource('BotaoSecundario')
            $bx.Content = [string][char]0x00D7
            $bx.Padding = '0'
            $bx.MinWidth = 26
            $bx.Height = 24
            $bx.FontSize = 15
            $bx.ToolTip = if ($emExec) { 'A fila não pode mudar durante a execução.' } else { 'Tirar da fila' }
            $bx.IsEnabled = -not $emExec
            $bx.Tag = "fila:$func"
            [System.Windows.Automation.AutomationProperties]::SetName($bx, "Tirar da fila: $(Get-GuiTituloAcao $a)")
            [System.Windows.Controls.Grid]::SetColumn($bx, 3)
            $bx.Add_Click({ param($s, $e)
                try {
                    $e.Handled = $true
                    if ($impl) { $cbLista.SelectedItem = $null } else { & $cbDefinir $func $false }
                } catch { Show-GuiHandlerError -Contexto 'Tirar da fila' -ErroObj $_ }
            }.GetNewClosure())
            [void]$g.Children.Add($bx)
            $linha.Child = $g
            $linha.Add_MouseLeftButtonUp({ param($s, $e)
                try { & $cbSelecionar $func } catch { Show-GuiHandlerError -Contexto 'Abrir ação da fila' -ErroObj $_ }
            }.GetNewClosure())
            [void]$pnlFila.Children.Add($linha)
        }
        if ($focoFunc) { [void](& $focarBotaoFila $focoFunc $focoIdx) }
    }

    # Atualiza no lugar (sem remontar) selo e botão de cada cartão de rotina conforme a fila, as preferências e a execução.
    $atualizarSelosCards = {
        $trava = $st.Fila.Count -gt 0
        foreach ($c in $pnlCards.Children) {
            $f = [string]$c.Tag
            $oculta = [bool]$st.Ocultas[$f]
            Set-GuiCardFila -Card $c -NaFila ((-not $oculta) -and [bool]$st.Marcados[$f]) -Oculta $oculta -Travada $trava -Janela $window
        }
    }

    # Atualiza tudo que depende da fila: contador, coluna da fila, aviso de destrutiva, parâmetros, botão Executar
    # (vermelho/Perigoso quando há destrutiva) e os selos dos cartões de rotina.
    $atualizarMarcadas = {
        try {
            $fe = & $filaVisivel
            $emExec = [bool]$fe.Executando
            $itens = @($fe.Itens)
            $n = if ($fe.Implicita) { 0 } else { $itens.Count }
            $txtMarcadas.Text = if ($n) { "$n na fila" } else { '' }
            $btnLimparFila.IsEnabled = ($n -gt 0) -and -not $emExec
            $btnMarcarTodas.IsEnabled = -not $emExec
            $btnDesmarcarTodas.IsEnabled = -not $emExec
            $lstAcoes.Tag = if ($emExec) { 'exec' } else { $null }   # o modelo das linhas desliga Adicionar/Tirar
            & $renderFila $fe
            $temDestr = @($itens | Where-Object { $_.Destr }).Count -gt 0
            if ($temDestr) {
                $avisoFila.Visibility = 'Visible'
                $txtAvisoFila.Text = if ($st.Prefs.ConfirmarDestrutivas) { 'A fila tem ação destrutiva. Será pedida uma confirmação antes de rodar.' } else { 'A fila tem ação destrutiva. A confirmação antes de rodar está desligada em Personalizar.' }
            } else {
                $avisoFila.Visibility = 'Collapsed'
            }
            # Parâmetros e argumentos extras só valem para a ação selecionada que está na fila.
            $selFunc = if ($st.Selecao) { [string]$st.Selecao.Func } else { '' }
            $selNaFila = [bool]$selFunc -and (@($itens | Where-Object { $_.Func -eq $selFunc }).Count -gt 0)
            # Parâmetros e "Ver comando equivalente" aparecem para a ação selecionada, esteja ou não na fila (como antes do redesenho).
            $blocoParams.Visibility = 'Visible'
            if (-not $st.Selecao) {
                $txtParamsDica.Visibility = 'Collapsed'
            } elseif (-not $selNaFila -and $n -gt 0) {
                $txtParamsDica.Text = 'Esta ação não está na fila: os campos abaixo só valem se você adicioná-la. As da fila usam os valores padrão.'
                $txtParamsDica.Visibility = 'Visible'
            } elseif ($itens.Count -gt 1) {
                $txtParamsDica.Text = 'Os campos abaixo valem só para esta ação; as outras da fila usam os valores padrão.'
                $txtParamsDica.Visibility = 'Visible'
            } else {
                $txtParamsDica.Visibility = 'Collapsed'
            }
            if (-not $emExec -and -not $st.Handle) {
                $btnExec.Content = if ($n) { "Executar $n $(if ($n -gt 1) { 'ações' } else { 'ação' })" } else { 'Executar' }
                $btnExec.IsEnabled = ($n -gt 0) -or ($null -ne $lstAcoes.SelectedItem)
                $btnExec.Style = $window.FindResource($(if ($temDestr) { 'BotaoPerigoso' } else { 'BotaoPrimario' }))
            }
            & $atualizarSelosCards
        } catch { Show-GuiHandlerError -Contexto 'Atualizar fila' -ErroObj $_ }
    }
    $Refiltrar = {
        try {
            # Guarda o estado atual antes de redesenhar a lista
            foreach ($it in $lstAcoes.Items) {
                $st.Marcados[$it.Acao.Func] = [bool]$it.Marcado
                if ($it.Estado -and $it.Estado -ne 'exec') { $st.Resultados[$it.Acao.Func] = @{ Estado = $it.Estado; Cor = $it.ResultadoCor } }
            }
            $termo = ('' + $txtBusca.Text).Trim().ToLower()
            $st.TermoAplicado = $termo
            $cat = & $catAtual
            $st.Refiltrando = $true   # a troca de seleção causada pela limpeza da lista não precisa redesenhar a fila agora
            $lstAcoes.Items.Clear()
            foreach ($a in $catalogo) {
                if ($cat -ne 'Todas' -and [string]$a.Cat -ne $cat) { continue }
                if ($st.Ocultas[[string]$a.Func]) { continue }
                # [string] em todos os campos: Desc ou Cat nulos no catálogo não derrubam a busca nem tiram a ação do filtro
                if ($termo -and -not (
                        (([string]$a.Titulo).ToLower().Contains($termo)) -or
                        (([string]$a.Desc).ToLower().Contains($termo)) -or
                        (([string]$a.Func).ToLower().Contains($termo)) -or
                        (([string]$a.Cat).ToLower().Contains($termo)))) { continue }
                $cor = if ($a.Destr) { [string]$st.TemaAtual.Danger } else { [string]$st.TemaAtual.Ink }
                $marca = if ($a.Destr) { [string][char]0x26A0 } else { [string][char]0x2022 }
                $item = [GuiAcaoItemV2]::new()
                # Título nulo ou vazio: mostra "(sem título)" em vez de uma linha em branco
                $item.Titulo = if ([string]::IsNullOrWhiteSpace([string]$a.Titulo)) { '(sem título)' } else { [string]$a.Titulo }
                $item.Marca = $marca
                $item.Cor = $cor
                $item.Acao = $a
                $item.Marcado = [bool]$st.Marcados[$a.Func]
                if ($st.Resultados.ContainsKey($a.Func)) {
                    $res = $st.Resultados[$a.Func]
                    $item.Definir([string]$res.Estado, [string]$res.Cor)
                }
                [void]$lstAcoes.Items.Add($item)
            }
            $st.Refiltrando = $false
            $totalVisiveis = $st.TotalVisiveis
            $txtContagem.Text = "$($lstAcoes.Items.Count) de $totalVisiveis ações"
            $txtListaVazia.Visibility = if ($lstAcoes.Items.Count -eq 0) { 'Visible' } else { 'Collapsed' }
            $txtStatus.Text = "$($lstAcoes.Items.Count) ação(ões) listada(s)."
            & $atualizarMarcadas
        } catch { $st.Refiltrando = $false; Show-GuiHandlerError -Contexto 'Filtrar ações' -ErroObj $_ }
    }

    # Cartões das rotinas completas: largura ajustada à coluna (como "auto-fill" de grade) e selo Pronta/Na fila.
    $ajustarCards = {
        $larg = [double]$pnlCards.ActualWidth
        if ($larg -le 0) { return }
        $colunas = [Math]::Max(1, [Math]::Floor($larg / 180))
        $w = [Math]::Floor($larg / $colunas) - 10
        foreach ($c in $pnlCards.Children) { $c.Width = [Math]::Max(150, $w) }
    }
    $pnlCards.Add_SizeChanged({ param($s, $e) try { & $ajustarCards } catch { Show-GuiHandlerError -Contexto 'Ajustar cartões' -ErroObj $_ } })

    # Adiciona ou tira da fila a ação da rotina (cartão)
    $alternarRotina = {
        param([string]$Func)
        & $definirMarca $Func (-not (& $estaMarcada $Func))
    }

    # Remonta os cartões. Só é chamado quando muda o que o cartão mostra (catálogo/status, tema, preferências);
    # marcar ou tirar da fila usa $atualizarSelosCards (no lugar). Devolve o foco ao botão do mesmo cartão.
    $renderCards = {
        param([switch]$Recarregar)
        if ($Recarregar -or $null -eq $st.StatusCache) { $st.StatusCache = Get-GuiStatus }
        $focoFunc = $null
        $focado = [System.Windows.Input.Keyboard]::FocusedElement
        if ($focado -is [System.Windows.Controls.Button] -and $focado.Parent -is [System.Windows.Controls.StackPanel] -and $pnlCards.Children -contains $focado.Parent.Parent) {
            $focoFunc = [string]$focado.Parent.Parent.Tag
        }
        $pnlCards.Children.Clear()
        $statusAtual = $st.StatusCache
        $rotinas = $st.Rotinas
        foreach ($rot in $rotinas.Keys) {
            $reg = $statusAtual[$rot]
            $func = [string]$rotinas[$rot]
            $acao = $catalogo | Where-Object { $_.Func -eq $func } | Select-Object -First 1
            $oculta = [bool]$st.Ocultas[$func]
            $naFila = (-not $oculta) -and [bool]$st.Marcados[$func]
            [void]$pnlCards.Children.Add((New-GuiCard -Rotina $rot -Func $func -Registro $reg -Tema $st.TemaAtual -Janela $window -SelecionarAcao $selecionarAcao -Acao $acao -NaFila $naFila -Oculta $oculta -AlternarFila $alternarRotina))
        }
        & $atualizarSelosCards
        & $ajustarCards
        if ($focoFunc) {
            $pnlCards.UpdateLayout()
            $novo = $pnlCards.Children | Where-Object { [string]$_.Tag -eq $focoFunc } | Select-Object -First 1
            if ($novo) { [void]$novo.Child.Children[$novo.Child.Children.Count - 1].Focus() }
        }
    }

    # Seleciona uma ação pela Função (usado pelos cartões): limpa a busca, volta para "Todas" e rola até a linha.
    $selecionarAcao = {
        param([string]$Func)
        $txtBusca.Text = ''
        [void](& $selecionarCategoria 'Todas')
        & $Refiltrar
        foreach ($item in $lstAcoes.Items) {
            if ($item.Acao.Func -eq $Func) {
                $lstAcoes.SelectedItem = $item
                $lstAcoes.ScrollIntoView($item)   # lista virtualizada: gera o contêiner da linha antes de pedir BringIntoView
                $lstAcoes.UpdateLayout()
                $cont = $lstAcoes.ItemContainerGenerator.ContainerFromItem($item)
                if ($cont) { $cont.BringIntoView() }
                break
            }
        }
    }
    # Seleciona uma ação da fila: se estiver na lista atual só seleciona; senão usa o caminho dos cartões.
    $selecionarNaFila = {
        param([string]$Func)
        foreach ($item in $lstAcoes.Items) {
            if ($item.Acao.Func -eq $Func) { $lstAcoes.SelectedItem = $item; return }
        }
        & $selecionarAcao $Func
    }

    # Busca com atraso de 200 ms: digitar rápido refiltra uma vez só, ao parar (cada refiltro refaz a lista inteira).
    # O termo já aplicado fica em $st.TermoAplicado, então um refiltro direto (cartões, categoria) não é repetido pelo atraso.
    $timerBusca = New-Object System.Windows.Threading.DispatcherTimer
    $timerBusca.Interval = [TimeSpan]::FromMilliseconds(200)
    $timerBusca.Add_Tick({ param($s, $e)
        try {
            $s.Stop()
            if ((('' + $txtBusca.Text).Trim().ToLower()) -ne $st.TermoAplicado) { & $Refiltrar }
        } catch { Show-GuiHandlerError -Contexto 'Busca' -ErroObj $_ }
    })
    # Aplica já a busca digitada e ainda não aplicada (usado antes de executar por teclado ou botão)
    $aplicarBuscaPendente = { if ($timerBusca.IsEnabled) { $timerBusca.Stop(); & $Refiltrar } }
    $txtBusca.Add_TextChanged({ param($s, $e)
        try { $timerBusca.Stop(); $timerBusca.Start() } catch { Show-GuiHandlerError -Contexto 'Busca' -ErroObj $_ }
    })
    $lstCat.Add_SelectionChanged({ param($s, $e) try { & $Refiltrar } catch { Show-GuiHandlerError -Contexto 'Trocar categoria' -ErroObj $_ } })

    # Adicionar / tirar da fila todas as ações visíveis (lista filtrada).
    $btnMarcarTodas.Add_Click({ param($s, $e)
        try { foreach ($it in $lstAcoes.Items) { $it.Marcado = $true }; & $atualizarMarcadas }
        catch { Show-GuiHandlerError -Contexto 'Marcar todas' -ErroObj $_ }
    })
    $btnDesmarcarTodas.Add_Click({ param($s, $e)
        try { foreach ($it in $lstAcoes.Items) { $it.Marcado = $false }; & $atualizarMarcadas }
        catch { Show-GuiHandlerError -Contexto 'Desmarcar todas' -ErroObj $_ }
    })
    # Limpar a fila inteira (inclusive o que o filtro esconde)
    $btnLimparFila.Add_Click({ param($s, $e)
        try {
            foreach ($k in @($st.Marcados.Keys)) { $st.Marcados[$k] = $false }
            foreach ($it in $lstAcoes.Items) { $it.Marcado = $false }
            & $atualizarMarcadas
        } catch { Show-GuiHandlerError -Contexto 'Limpar fila' -ErroObj $_ }
    })
    # Primeiro descendente visual de um tipo (usado para achar o ContentPresenter do modelo de uma linha)
    $acharDescendente = {
        param($Raiz, [type]$Tipo)
        $n = [System.Windows.Media.VisualTreeHelper]::GetChildrenCount($Raiz)
        for ($i = 0; $i -lt $n; $i++) {
            $f = [System.Windows.Media.VisualTreeHelper]::GetChild($Raiz, $i)
            if ($Tipo.IsInstanceOfType($f)) { return $f }
            $r = & $acharDescendente $f $Tipo
            if ($r) { return $r }
        }
        return $null
    }
    # Botões Adicionar / Tirar da fila de cada linha da lista (Click sobe até o ListBox)
    $manipuladorClique = [System.Windows.RoutedEventHandler]{ param($s, $e)
        try {
            $botao = $e.OriginalSource -as [System.Windows.Controls.Button]
            if (-not $botao) { return }
            $item = $botao.DataContext
            if (-not $item -or $item.GetType().Name -ne 'GuiAcaoItemV2') { return }
            $e.Handled = $true
            if ($st.Fila.Count -gt 0) { return }   # fila congelada durante a execução
            $item.Marcado = -not $item.Marcado
            if ($item.Marcado) { $lstAcoes.SelectedItem = $item }
            & $atualizarMarcadas
            # O botão clicado some (Adicionar vira Tirar da fila e vice-versa): o foco vai para o botão equivalente da mesma linha.
            $cont = $lstAcoes.ItemContainerGenerator.ContainerFromItem($item)
            if ($cont) {
                $cont.UpdateLayout()
                $nomeAlvo = if ($item.Marcado) { 'BtnTirar' } else { 'BtnAdd' }
                $apres = & $acharDescendente $cont ([System.Windows.Controls.ContentPresenter])
                if ($apres -and $apres.ContentTemplate) {
                    $alvo = $apres.ContentTemplate.FindName($nomeAlvo, $apres)
                    if ($alvo) { [void]$alvo.Focus() }
                }
            }
        } catch { Show-GuiHandlerError -Contexto 'Fila de ações' -ErroObj $_ }
    }
    $lstAcoes.AddHandler([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent, $manipuladorClique)

    & $Refiltrar
    & $renderCards -Recarregar

    # Log: nível inicial e troca de filtro
    $cboNivel.Add_SelectionChanged({ param($s, $e)
        try { $st.FiltroNivel = [string]$cboNivel.SelectedItem.Nivel; & $renderLog }
        catch { Show-GuiHandlerError -Contexto 'Filtrar log' -ErroObj $_ }
    })

    # Monta os controles dinâmicos de parâmetros da ação selecionada
    $renderParams = {
        param($a)
        $pnlParams.Children.Clear()
        $st.ParamControls = @{}
        $temParams = @($a.Params).Count -gt 0
        $paramsTit.Visibility = if ($temParams) { 'Visible' } else { 'Collapsed' }
        if (-not $temParams) { return }
        foreach ($p in $a.Params) {
            $c = $null
            if ($p.Tipo -eq 'switch') {
                $c = New-Object System.Windows.Controls.CheckBox
                $c.Content = $p.Rotulo
                $c.IsChecked = [bool]$p.Default
                $c.Margin = '0,4,0,0'
                [void]$pnlParams.Children.Add($c)
            } else {
                $lbl = New-Object System.Windows.Controls.TextBlock
                $lbl.Text = $p.Rotulo
                $lbl.Margin = '0,8,0,3'
                $lbl.TextWrapping = 'Wrap'
                $lbl.Foreground = $window.FindResource('Muted')
                [void]$pnlParams.Children.Add($lbl)
                switch ($p.Tipo) {
                    'choice' {
                        $c = New-Object System.Windows.Controls.ComboBox
                        foreach ($o in $p.Opcoes) { [void]$c.Items.Add($o) }
                        if ($p.Default) { $c.SelectedItem = $p.Default } elseif ($c.Items.Count) { $c.SelectedIndex = 0 }
                    }
                    'password' {
                        $c = New-Object System.Windows.Controls.PasswordBox
                    }
                    default {
                        $c = New-Object System.Windows.Controls.TextBox
                        $c.Text = [string]$p.Default
                    }
                }
                $c.Margin = '0,0,0,0'

                # Botão "Procurar pasta..." ou "Procurar arquivo(s)..." ao lado de campos com Pasta/Arquivo.
                # NOTA: $p é Hashtable; acesso direto ($p.Pasta) retorna $null se a chave não existir.
                $temBotaoPasta = [bool]$p.Pasta -and ($c -is [System.Windows.Controls.TextBox])
                $temBotaoArquivo = [bool]$p.Arquivo -and ($c -is [System.Windows.Controls.TextBox])
                if ($temBotaoPasta -or $temBotaoArquivo) {
                    $gridPasta = New-Object System.Windows.Controls.Grid
                    $colTxt = New-Object System.Windows.Controls.ColumnDefinition
                    $colTxt.Width = New-Object System.Windows.GridLength(1, [System.Windows.GridUnitType]::Star)
                    $colBtn = New-Object System.Windows.Controls.ColumnDefinition
                    $colBtn.Width = 'Auto'
                    [void]$gridPasta.ColumnDefinitions.Add($colTxt)
                    [void]$gridPasta.ColumnDefinitions.Add($colBtn)
                    [System.Windows.Controls.Grid]::SetColumn($c, 0)
                    [void]$gridPasta.Children.Add($c)

                    $btnPasta = New-Object System.Windows.Controls.Button
                    $btnPasta.Content = if ($temBotaoArquivo) { 'Arquivo' } else { 'Pasta' }
                    $btnPasta.Padding = '8,4'
                    $btnPasta.Margin = '6,0,0,0'
                    $btnPasta.ToolTip = if ($temBotaoArquivo) { 'Procurar arquivo(s)...' } else { 'Procurar pasta...' }
                    $btnPasta.Style = $window.FindResource('BotaoSecundario')
                    [System.Windows.Controls.Grid]::SetColumn($btnPasta, 1)

                    $txtRef = $c
                    $ehListaDePastas = ($p.Tipo -eq 'paths')
                    $ehListaDeArquivos = ($p.Tipo -eq 'files')
                    $ehArquivo = $temBotaoArquivo
                    $btnPasta.Add_Click({ param($s, $e)
                        try {
                            if ($ehArquivo) {
                                $dlg = New-Object System.Windows.Forms.OpenFileDialog
                                $dlg.Title = 'Selecione o(s) arquivo(s)'
                                $dlg.Multiselect = $true
                                $dlg.Filter = 'Vídeos (*.mp4;*.mkv;*.avi;*.mov)|*.mp4;*.mkv;*.avi;*.mov|Todos os arquivos (*.*)|*.*'
                                if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                                    $selecionados = $dlg.FileNames -join ';'
                                    if ($ehListaDeArquivos -and $txtRef.Text.Trim()) {
                                        $txtRef.Text = $txtRef.Text.TrimEnd(';') + ';' + $selecionados
                                    } else {
                                        $txtRef.Text = $selecionados
                                    }
                                }
                            } else {
                                $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
                                $dlg.Description = 'Selecione a pasta'
                                $dlg.ShowNewFolderButton = $true
                                if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                                    if ($ehListaDePastas -and $txtRef.Text.Trim()) {
                                        $txtRef.Text = $txtRef.Text.TrimEnd(';') + ';' + $dlg.SelectedPath
                                    } else {
                                        $txtRef.Text = $dlg.SelectedPath
                                    }
                                }
                            }
                        } catch { Show-GuiHandlerError -Contexto 'Procurar pasta ou arquivo' -ErroObj $_ }
                    }.GetNewClosure())

                    [void]$gridPasta.Children.Add($btnPasta)
                    [void]$pnlParams.Children.Add($gridPasta)
                } else {
                    [void]$pnlParams.Children.Add($c)
                }
            }
            # AppObj (só nos checkboxes de "Instalar aplicativos") junta todos os marcados em um único -Apps.
            $st.ParamControls[$p.Nome] = @{ Ctrl=$c; Tipo=$p.Tipo; AppObj=$p.AppObj }

            if ($p.Exemplo) {
                $hint = New-Object System.Windows.Controls.TextBlock
                $hint.Text = $p.Exemplo
                $hint.FontSize = 11
                $hint.FontStyle = 'Italic'
                $hint.TextWrapping = 'Wrap'
                $hint.Margin = '0,2,0,4'
                $hint.Foreground = $window.FindResource('Muted')
                [void]$pnlParams.Children.Add($hint)
            }
        }
    }

    # Monta { Splat; Extra; Senhas } a partir dos controles. Senhas ficam só em memória.
    $MontarSplatExtra = {
        $splat = @{}
        $appsMarcados = @()
        $senhas = @()
        foreach ($nome in $st.ParamControls.Keys) {
            $pc = $st.ParamControls[$nome]
            if ($pc.AppObj) {
                if ([bool]$pc.Ctrl.IsChecked) { $appsMarcados += $pc.AppObj }
                continue
            }
            switch ($pc.Tipo) {
                'switch'   { $splat[$nome] = [bool]$pc.Ctrl.IsChecked }
                'choice'   { $v = '' + $pc.Ctrl.SelectedItem; if ($v) { $splat[$nome] = $v } }
                'paths'    { $v = ('' + $pc.Ctrl.Text).Trim(); if ($v) { $splat[$nome] = @($v -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } }
                'files'    { $v = ('' + $pc.Ctrl.Text).Trim(); if ($v) { $splat[$nome] = @($v -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } }
                'password' {
                    # Senhas das contas vão como SecureString direto do PasswordBox (sem passar por texto em claro)
                    if ($nome -like 'Senha*') {
                        $sp = $pc.Ctrl.SecurePassword
                        if ($sp -and $sp.Length -gt 0) { $splat[$nome] = $sp; $senhas += $nome }
                    }
                    else { $v = $pc.Ctrl.Password; if ($v) { $splat[$nome] = $v; $senhas += $nome } }
                }
                default    { $v = ('' + $pc.Ctrl.Text).Trim(); if ($v) { $splat[$nome] = $v } }
            }
        }
        if ($appsMarcados.Count) { $splat['Apps'] = $appsMarcados }
        $extra = @()
        $rawExtra = ('' + $txtExtra.Text).Trim()
        if ($rawExtra) { $extra = @($rawExtra -split '\s+') }
        return @{ Splat = $splat; Extra = $extra; Senhas = $senhas }
    }

    $lstAcoes.Add_SelectionChanged({ param($s, $e)
      try {
        if ($st.Refiltrando) { return }   # o Refiltrar redesenha a fila no fim
        $sel = $lstAcoes.SelectedItem
        if (-not $sel) {
            # Sem seleção: o detalhe anterior continua na tela (como antes); só a fila e o botão são recalculados.
            & $atualizarMarcadas
            return
        }
        $a = $sel.Acao
        $st.Selecao = $a
        $txtDetVazio.Visibility = 'Collapsed'
        $blocoDetalhe.Visibility = 'Visible'
        $detTitulo.Text = Get-GuiTituloAcao $a
        $detCat.Text = "Categoria: $($a.Cat)"
        $detFunc.Text = $a.Func + '()'
        $detDesc.Text = if ($a.Desc) { $a.Desc } else { 'Sem descrição disponível.' }
        $detAviso.Text = if ($a.Destr) { 'Ação destrutiva. Confira o resumo antes de executar.' } else { '' }
        $txtExtra.Text = ''
        & $renderParams $a
        $temParams = @($a.Params).Count -gt 0
        $txtArgDica.Text = if ($temParams) {
            'Use os campos acima (mais simples) ou digite parâmetros extras, se souber a sintaxe.'
        } else {
            'Deixe em branco, a menos que saiba os parâmetros aceitos por esta função.'
        }
        $txtStatus.Text = ''
        & $atualizarMarcadas
      } catch { Show-GuiHandlerError -Contexto 'Selecionar ação' -ErroObj $_ }
    })

    # Duplo clique numa ação SEM parâmetros executa direto (ações com parâmetros pedem o botão).
    $lstAcoes.Add_MouseLeftButtonDown({ param($s, $e)
        try {
            if ($e.ClickCount -ne 2) { return }
            $origem = $e.OriginalSource
            while ($origem -and -not ($origem -is [System.Windows.Controls.ListBoxItem])) {
                $origem = [System.Windows.Media.VisualTreeHelper]::GetParent($origem)
            }
            if (-not $origem) { return }
            $sel = $lstAcoes.SelectedItem
            if (-not $sel) { return }
            $temParams = @($sel.Acao.Params).Count -gt 0
            if (-not $temParams -and $btnExec.IsEnabled) {
                $btnExec.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent)))
            }
        } catch { Show-GuiHandlerError -Contexto 'Duplo clique na ação' -ErroObj $_ }
    })

    # Executar: confirmação com resumo para ações destrutivas, depois runspace de fundo.
    # Parâmetros padrão de uma ação (checkboxes vazios por padrão, então só entram os valores default).
    $ParamsPadrao = {
        param($a)
        $splat = @{}
        $temParams = @($a.Params).Count -gt 0
        $apps = @()
        if ($temParams) {
            foreach ($p in $a.Params) {
                if ($p.AppObj) { if ([bool]$p.Default) { $apps += $p.AppObj }; continue }
                switch ($p.Tipo) {
                    'switch'   { $splat[$p.Nome] = [bool]$p.Default }
                    'password' { }
                    'paths'    { if ($p.Default) { $splat[$p.Nome] = @(('' + $p.Default) -split ';' | Where-Object { $_ }) } }
                    'files'    { if ($p.Default) { $splat[$p.Nome] = @(('' + $p.Default) -split ';' | Where-Object { $_ }) } }
                    default    { if ($p.Default) { $splat[$p.Nome] = $p.Default } }
                }
            }
        }
        if ($apps.Count) { $splat['Apps'] = $apps }
        return @{ Splat = $splat; Extra = @(); Senhas = @() }
    }

    # Monta a fila: as ações da fila de execução (marcadas, na ordem do catálogo) ou, se nenhuma estiver
    # marcada, a ação selecionada. A ação selecionada usa os parâmetros da tela; as outras usam os padrões da ação.
    $montarFila = {
        $fila = New-Object System.Collections.Generic.List[object]
        $marcadas = @((& $filaEfetiva).Itens)
        if ($marcadas.Count -eq 0 -and $st.Selecao) { $marcadas = @($st.Selecao) }
        foreach ($a in $marcadas) {
            $ehSelecionada = ($st.Selecao -and $a.Func -eq $st.Selecao.Func)
            $m = if ($ehSelecionada) { & $MontarSplatExtra } else { & $ParamsPadrao $a }
            # Install-Applications sem -Apps instalaria TUDO: sem app marcado, a ação é pulada.
            if ($a.Func -eq 'Install-Applications' -and -not $m.Splat.ContainsKey('Apps')) {
                & $anexarLog "[Warning] $(Get-GuiTituloAcao $a): nenhum aplicativo marcado. Ação pulada." 'aviso'
                continue
            }
            $fila.Add([pscustomobject]@{ Acao = $a; Splat = $m.Splat; Extra = $m.Extra; Senhas = $m.Senhas })
        }
        return ,$fila
    }

    # Acha o item da lista (ação) pela Função e troca a marca ✓/✗ ou "em execução".
    $marcarItem = {
        param([string]$Func, [string]$Estado, [string]$Cor)
        $st.Resultados[$Func] = @{ Estado = $Estado; Cor = $Cor }
        foreach ($it in $lstAcoes.Items) {
            if ($it.Acao.Func -eq $Func) { $it.Definir($Estado, $Cor) }
        }
        & $renderFila (& $filaVisivel)   # mostra ✓, ✗ ou … ao lado do item na fila
    }

    # Encerra a fila: restaura botões e mostra o resultado geral.
    $finalizarFila = {
        $prgExec.IsIndeterminate = $false
        $prgExec.Visibility = 'Collapsed'
        $tempoTxt = if ($st.CronometroFila) { ' (' + $st.CronometroFila.Elapsed.ToString('mm\:ss') + ')' } else { '' }
        $st.Fila = New-Object System.Collections.Generic.List[object]
        $st.FilaIdx = 0
        $st.Acao = $null
        & $atualizarMarcadas
        $geral = if ($st.FilaErros -gt 0) { 'erro' } elseif ($st.FilaAvisos -gt 0) { 'aviso' } else { 'sucesso' }
        $resumoFila = "$($st.FilaTotal) ação(ões): $($st.FilaOk) ✓, $($st.FilaErros) ✗."
        switch ($geral) {
            'erro'  { $txtStatus.Text = "Concluído com falhas. $resumoFila$tempoTxt Veja o log."; $txtStatus.Foreground = $window.FindResource('Danger') }
            'aviso' { $txtStatus.Text = "Concluído com avisos. $resumoFila$tempoTxt Veja o log."; $txtStatus.Foreground = $window.FindResource('Aviso') }
            default { $txtStatus.Text = "Concluído. $resumoFila$tempoTxt"; $txtStatus.Foreground = $window.FindResource('Ink') }
        }
        & $anexarLog ">>> Fim da fila: $resumoFila$tempoTxt" 'info'
    }

    # Inicia a próxima ação da fila no runspace de fundo (ou encerra a fila).
    $iniciarProximo = {
        if ($st.FilaIdx -ge $st.Fila.Count) { & $finalizarFila; return }
        $item = $st.Fila[$st.FilaIdx]
        $a = $item.Acao
        $st.Acao = $a
        $n = $st.FilaIdx + 1
        $st.StatusBase = "Executando $n de $($st.Fila.Count): $(Get-GuiTituloAcao $a)..."
        $txtStatus.Text = $st.StatusBase
        $txtStatus.Foreground = $window.FindResource('Muted')
        & $marcarItem $a.Func 'exec' ([string]$st.TemaAtual.Func)
        & $anexarLog ">>> $(Get-GuiTituloAcao $a) ->$($a.Func)" 'info'
        try {
            if (-not $st.Worker) { $st.Worker = New-GuiWorkerRunspace }
            $st.RunInicio = $st.Linhas.Count
            $st.PS = [powershell]::Create()
            $st.PS.Runspace = $st.Worker
            [void]$st.PS.AddScript($global:GuiWorkerScript).AddArgument($a.Func).AddArgument($item.Splat).AddArgument($item.Extra).AddArgument($st.TemaAtual)
            $st.Handle = $st.PS.BeginInvoke()
            $st.Cronometro = [System.Diagnostics.Stopwatch]::StartNew()
        } catch {
            # Falha ao iniciar: conta como ✗ e segue para a próxima
            $st.Handle = $null
            & $anexarLog ("[Error] Falha ao iniciar $(Get-GuiTituloAcao $a): " + $_.Exception.Message) 'erro'
            & $marcarItem $a.Func 'erro' ([string]$st.TemaAtual.Danger)
            $st.FilaErros = [int]$st.FilaErros + 1
            $st.FilaIdx = [int]$st.FilaIdx + 1
            & $iniciarProximo
            return
        }
        $prgExec.Visibility = 'Visible'
        $prgExec.IsIndeterminate = $true
        $btnExec.IsEnabled = $false
        $btnExec.Content = 'Executando...'
    }

    # Executar: confirmação única com o resumo da fila (se houver destrutivas), depois a fila no runspace de fundo.
    $executar = {
        if ($st.Handle -or $st.Fila.Count -gt 0) { return }
        # Busca digitada e ainda não aplicada (atraso de 200 ms): aplica antes, para a fila refletir a lista na tela.
        & $aplicarBuscaPendente
        # Com o filtro aplicado, o botão Executar já reflete a tela: sem marcada e sem ação selecionada na lista, não há o que rodar
        # (a ação selecionada antes da busca, agora oculta, não pode rodar sozinha).
        if (-not $btnExec.IsEnabled) { return }
        $fila = & $montarFila
        if ($fila.Count -eq 0) { $txtStatus.Text = 'Nada para executar. Marque ações na lista ou selecione uma.'; return }
        $temDestrutiva = @($fila | Where-Object { $_.Acao.Destr }).Count -gt 0
        if ($temDestrutiva -and $st.Prefs.ConfirmarDestrutivas) {
            $linhas = @($fila | ForEach-Object { "- $(Get-GuiTituloAcao $_.Acao)  [$($_.Acao.Func)]" })
            $resumo = "Ações a executar em sequência ($($fila.Count)):`n" + ($linhas -join "`n") + "`n`nAs alterações serão feitas no computador."
            $ok = Show-GuiConfirmacao -Titulo 'Confirmar ações' -Texto $resumo -TextoBotao 'Executar' -Perigosa $true -Tema $st.TemaAtual -Dono $window
            if (-not $ok) { $txtStatus.Text = 'Execução cancelada.'; return }
        }
        # Nova execução: zera os resultados (✓ ✗) da anterior, para não aparecerem na fila e na lista antes de rodar
        $st.Resultados = @{}
        foreach ($it in $lstAcoes.Items) { $it.Definir('', '') }
        $st.Fila = $fila
        $st.FilaIdx = 0
        $st.FilaTotal = $fila.Count
        $st.FilaOk = 0; $st.FilaErros = 0; $st.FilaAvisos = 0
        $st.CronometroFila = [System.Diagnostics.Stopwatch]::StartNew()
        & $atualizarMarcadas   # painel passa a mostrar a fila que roda e trava remover, Limpar, Adicionar e Tirar da fila
        & $iniciarProximo
    }

    $btnExec.Add_Click({ param($s, $e)
        try { & $executar } catch { Show-GuiHandlerError -Contexto 'Executar ação' -ErroObj $_ }
    })

    # Personalizar
    $btnPers.Add_Click({ param($s, $e)
        try {
            if (Show-GuiPreferences -Owner $window -Prefs $st.Prefs -Catalogo $catalogo) {
                Save-GuiPrefs -Prefs $st.Prefs
                $st.TemaAtual = Set-GuiAppearance -Window $window -Prefs $st.Prefs
                & $recalcularOcultas
                & $preencherCategorias
                & $Refiltrar
                & $renderCards -Recarregar
                & $renderLog
                & $atualizarBotaoTema
                $txtStatus.Text = 'Preferências aplicadas.'
            }
        } catch { Show-GuiHandlerError -Contexto 'Abrir Personalizar' -ErroObj $_ }
    })

    # Tema na barra superior: percorre Automático, Claro e Escuro (o rótulo mostra o modo atual; Automático segue o
    # Windows e continua alcançável). Grava a escolha na preferência. Alto contraste só muda em Personalizar.
    $atualizarBotaoTema = {
        if ($st.TemaAtual.Nome -eq 'AltoContraste' -or $st.Prefs.Tema -eq 'AltoContraste') {
            $btnTema.Content = 'Alto contraste'
            $btnTema.IsEnabled = $false
            # Desabilitado mas legível: opacidade total e cor do texto do tema (o estilo aplicaria 0,45)
            $btnTema.Opacity = 1
            $btnTema.SetResourceReference([System.Windows.Controls.Control]::ForegroundProperty, 'Ink')
            $btnTema.ToolTip = 'O alto contraste só muda em Personalizar.'
        } else {
            $btnTema.ClearValue([System.Windows.UIElement]::OpacityProperty)
            $btnTema.ClearValue([System.Windows.Controls.Control]::ForegroundProperty)
            $modo = switch ([string]$st.Prefs.Tema) { 'Claro' { 'Claro' } 'Escuro' { 'Escuro' } default { 'Automático' } }
            $btnTema.Content = "Tema: $modo"
            $btnTema.IsEnabled = $true
            $btnTema.ToolTip = 'Alternar o tema: Automático (segue o Windows), Claro ou Escuro'
        }
        $nomeTema = if ($st.TemaAtual.Nome -eq 'AltoContraste' -or $st.Prefs.Tema -eq 'AltoContraste') { 'Alto contraste (muda em Personalizar)' } else { ([string]$btnTema.Content) -replace '^Tema:\s*', '' }
        [System.Windows.Automation.AutomationProperties]::SetName($btnTema, "Alternar tema. Modo atual: $nomeTema")
    }
    & $atualizarBotaoTema
    $btnTema.Add_Click({ param($s, $e)
        try {
            $st.Prefs.Tema = switch ([string]$st.Prefs.Tema) { 'Claro' { 'Escuro' } 'Escuro' { 'Automatico' } default { 'Claro' } }
            Save-GuiPrefs -Prefs $st.Prefs
            $st.TemaAtual = Set-GuiAppearance -Window $window -Prefs $st.Prefs
            & $renderCards   # remonta com as cores do novo tema, usando o status já carregado
            & $renderLog
            & $atualizarMarcadas
            & $atualizarBotaoTema
        } catch { Show-GuiHandlerError -Contexto 'Alternar tema' -ErroObj $_ }
    })

    # Andamento e log recolhível: a barra de progresso e o status continuam visíveis.
    $definirLogVisivel = {
        param([bool]$Visivel)
        $pnlLog.Visibility = if ($Visivel) { 'Visible' } else { 'Collapsed' }
        $btnLogToggle.Content = if ($Visivel) { 'Recolher' } else { 'Expandir' }
        & $ajustarAlturas
    }
    $btnLogToggle.Add_Click({ param($s, $e)
        try { $st.LogManual = $true; & $definirLogVisivel ($pnlLog.Visibility -ne 'Visible') }
        catch { Show-GuiHandlerError -Contexto 'Recolher log' -ErroObj $_ }
    })

    # Alturas que dependem da janela: a lista de ações tem rolagem própria (virtualizada) e o log divide o espaço da
    # coluna lateral com a fila, que nunca fica abaixo do mínimo útil.
    $ajustarAlturas = {
        $hMain = [double]$scrMain.ActualHeight
        if ($hMain -gt 0) { $lstAcoes.Height = [Math]::Max(240, $hMain - 150) }
        $vp = [double]$scrAside.ActualHeight                  # área visível da coluna lateral
        $logAltura = $vp - 400 - 12 - 150                     # sobra depois de uma fila confortável (400), do espaço entre cartões e do cabeçalho/filtros do log (150)
        $txtLog.Height = [Math]::Max(60, [Math]::Min(180, $logAltura))
        # Se fila (mínimo 310) e log não couberem, a coluna ganha rolagem em vez de cortar; senão ocupa exatamente a área visível.
        $logCartao = if ($pnlLog.Visibility -eq 'Visible') { 150 + $txtLog.Height } else { 100 }
        if ($vp -gt 0) { $grdAside.Height = [Math]::Max($vp, 310 + 12 + $logCartao) }
    }
    # Janela baixa recolhe o log sozinha (e janela alta o reabre), enquanto a pessoa não tiver usado o botão Recolher/Expandir.
    $window.Add_SizeChanged({ param($s, $e)
        try {
            if (-not $st.LogManual) {
                $deveVer = ([double]$window.ActualHeight -ge 760)
                if (($pnlLog.Visibility -eq 'Visible') -ne $deveVer) { & $definirLogVisivel $deveVer }
            }
            & $ajustarAlturas
        } catch { Show-GuiHandlerError -Contexto 'Ajustar alturas' -ErroObj $_ }
    })
    $scrMain.Add_SizeChanged({ param($s, $e) try { & $ajustarAlturas } catch { Show-GuiHandlerError -Contexto 'Ajustar alturas' -ErroObj $_ } })
    $scrAside.Add_SizeChanged({ param($s, $e) try { & $ajustarAlturas } catch { Show-GuiHandlerError -Contexto 'Ajustar alturas' -ErroObj $_ } })

    # Barra superior: dica da busca e indicação de administrador
    $txtBuscaDica.Text = "Buscar entre $(@($catalogo).Count) ações (Ctrl+F)"
    $ehAdmin = $false
    try { $ehAdmin = [bool](Test-IsAdmin) } catch { $ehAdmin = $false; Write-Verbose "Test-IsAdmin falhou: $($_.Exception.Message)" }
    $txtAdmin.Text = if ($ehAdmin) { "Administrador: $env:COMPUTERNAME" } else { "Sem permissão de administrador: $env:COMPUTERNAME" }
    if (-not $ehAdmin) { $ptAdmin.SetResourceReference([System.Windows.Shapes.Shape]::FillProperty, 'Aviso') }

    # Mostra o comando equivalente (senhas ocultas) sem executar nada
    $btnVerComando.Add_Click({ param($s, $e)
        try {
            $a = $st.Selecao
            if (-not $a) { return }
            $montado = & $MontarSplatExtra
            $cmd = ConvertTo-GuiCommandPreview -FuncName $a.Func -Splat $montado.Splat -Extra $montado.Extra -Senhas $montado.Senhas
            [System.Windows.MessageBox]::Show($cmd, 'Comando equivalente', 'OK', 'Information') | Out-Null
        } catch { Show-GuiHandlerError -Contexto 'Ver comando equivalente' -ErroObj $_ }
    })

    # Copiar log (texto visível no filtro atual)
    $btnCopiarLog.Add_Click({ param($s, $e)
        try {
            $textoCopia = & $textoLog
            if ($textoCopia) {
                [System.Windows.Clipboard]::SetText($textoCopia)
                $txtStatus.Text = 'Log copiado para a área de transferência.'
            }
        } catch { Show-GuiHandlerError -Contexto 'Copiar log' -ErroObj $_ }
    })

    # Exportar log completo (todas as linhas, independente do filtro)
    $btnExportarLog.Add_Click({ param($s, $e)
        try {
            $dlg = New-Object Microsoft.Win32.SaveFileDialog
            $dlg.Filter = 'Texto (*.txt)|*.txt'
            $dlg.FileName = "log-script-supremo-$(Get-Date -Format 'yyyyMMdd-HHmm').txt"
            if ($dlg.ShowDialog($window) -eq $true) {
                $linhas = @($st.Linhas | ForEach-Object { $_.Texto })
                Set-Content -LiteralPath $dlg.FileName -Value $linhas -Encoding UTF8
                $txtStatus.Text = "Log exportado: $($dlg.FileName)"
            }
        } catch { Show-GuiHandlerError -Contexto 'Exportar log' -ErroObj $_ }
    })

    # Atalhos: Ctrl+F busca; Enter executa (fora de campos de texto); Ctrl+Enter executa de qualquer lugar; Esc fecha.
    $window.Add_KeyDown({ param($s, $e)
        try {
            $ctrl = (([int][System.Windows.Input.Keyboard]::Modifiers) -band ([int][System.Windows.Input.ModifierKeys]::Control)) -ne 0
            $origem = $e.OriginalSource
            if ($ctrl -and $e.Key -eq 'F') {
                [void]$txtBusca.Focus()
                $txtBusca.SelectAll()
                $e.Handled = $true
            } elseif ($ctrl -and $e.Key -eq 'Return') {
                & $aplicarBuscaPendente
                if ($btnExec.IsEnabled) { $btnExec.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) }
                $e.Handled = $true
            } elseif ($e.Key -eq 'Return' -and -not $ctrl) {
                # Só a busca e a lista de ações (ListBoxItem da própria lista, não dos chips) executam com Enter; Window e chips não.
                $itemDaLista = ($origem -is [System.Windows.Controls.ListBoxItem]) -and ([System.Windows.Controls.ItemsControl]::ItemsControlFromItemContainer($origem) -eq $lstAcoes)
                $executavel = ($origem -eq $txtBusca) -or ($origem -eq $lstAcoes) -or $itemDaLista
                if ($executavel) {
                    & $aplicarBuscaPendente
                    $e.Handled = $true
                }
                if ($executavel -and $btnExec.IsEnabled) {
                    $btnExec.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent)))
                    $e.Handled = $true
                }
            } elseif ($e.Key -eq 'Escape') {
                $window.Close()
                $e.Handled = $true
            }
        } catch { Show-GuiHandlerError -Contexto 'Atalho de teclado' -ErroObj $_ }
    })

    # Runspace de fundo: lê o log ao vivo e detecta o fim da execução
    $timer = New-Object System.Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromMilliseconds(700)
    $timer.Add_Tick({ param($s, $e)
        try {
            if (Test-Path -LiteralPath $st.LogPath) {
                $fs = [System.IO.File]::Open($st.LogPath, 'Open', 'Read', 'ReadWrite')
                try {
                    if ($fs.Length -lt $st.LogPos) { $st.LogPos = 0; $st.Pendente = '' }
                    if ($fs.Length -gt $st.LogPos) {
                        $fs.Seek($st.LogPos, 'Begin') | Out-Null
                        $sr = New-Object System.IO.StreamReader($fs)
                        $novo = $sr.ReadToEnd()
                        $st.LogPos = $fs.Length
                        $texto = $st.Pendente + $novo
                        $ultimoFim = $texto.LastIndexOf("`n")
                        if ($ultimoFim -ge 0) {
                            $st.Pendente = $texto.Substring($ultimoFim + 1)
                            & $anexarLog $texto.Substring(0, $ultimoFim)
                        } else {
                            $st.Pendente = $texto
                        }
                    }
                } finally { $fs.Close() }
            }
        } catch { }

        # Tudo abaixo roda dentro do Tick do WPF: exceção sem tratamento derrubaria o ShowDialog.
        try {
        if ($st.Handle -and -not $st.Handle.IsCompleted -and $st.Cronometro) {
            $txtStatus.Text = $st.StatusBase + ' (' + $st.Cronometro.Elapsed.ToString('mm\:ss') + ')'
            # Barra de progresso real: se a função emitiu Write-Progress (Grant-WriteProgress), usa o último
            # percentual; sem progresso, a barra segue indeterminada (animada).
            try {
                $regs = $st.PS.Streams.Progress
                if ($regs -and $regs.Count -gt 0) {
                    $ult = $regs[$regs.Count - 1]
                    $regs.Clear()
                    $pctGui = [int]$ult.PercentComplete
                    if ($pctGui -ge 0 -and $pctGui -le 100) {
                        $prgExec.IsIndeterminate = $false
                        $prgExec.Minimum = 0; $prgExec.Maximum = 100
                        $prgExec.Value = $pctGui
                        if ($ult.StatusDescription) { $txtStatus.Text = $st.StatusBase + ' - ' + $ult.StatusDescription + ' (' + $st.Cronometro.Elapsed.ToString('mm\:ss') + ')' }
                    }
                }
            } catch { }
        }

        if ($st.Handle -and $st.Handle.IsCompleted) {
            $falha = $false
            try { [void]$st.PS.EndInvoke($st.Handle) }
            catch { $falha = $true; & $anexarLog ("[Error] Falha na execução: " + $_.Exception.Message) 'erro' }
            if ($st.PS.HadErrors) { $falha = $true }
            # Exceção e código de saída gravados pelo script de fundo (resultado real, não presumido)
            $codigoSaida = 0
            try {
                $ur = $st.Worker.SessionStateProxy.GetVariable('GuiUltimoResultado')
                if ($ur) {
                    if ($ur.Excecao) { $falha = $true }
                    $codigoSaida = [int]$ur.CodigoSaida
                    if ($codigoSaida -ne 0 -and $codigoSaida -ne 3010) { & $anexarLog ("[Error] Código de saída $codigoSaida.") 'erro' }
                }
            } catch { }
            try { $st.PS.Dispose() } catch { }
            $st.PS = $null; $st.Handle = $null
            if ($st.Cronometro) { $st.Cronometro.Stop() }
            $prgExec.IsIndeterminate = $false
            $prgExec.Visibility = 'Collapsed'
            $tempoTxt = if ($st.Cronometro) { ' (' + $st.Cronometro.Elapsed.ToString('mm\:ss') + ')' } else { '' }

            # Resultado real: exceção, erro do PowerShell ou linha de nível erro no log desta ação
            # (ConvertTo-GuiNivelLog); aviso não conta como falha.
            $seg = $st.Linhas.GetRange($st.RunInicio, $st.Linhas.Count - $st.RunInicio)
            $niveis = @($seg | ForEach-Object { $_.Nivel })
            $resultado = Get-GuiResultadoExec -Niveis $niveis -FalhaTecnica $falha -CodigoSaida $codigoSaida
            $rotina = Get-GuiRotinaPorFunc -Func $st.Acao.Func -Rotinas $st.Rotinas
            if ($rotina) {
                Set-GuiRotinaStatus -Rotina $rotina -Resultado $resultado -Acao $st.Acao.Titulo
                & $renderCards -Recarregar
            }
            if ($resultado -eq 'erro') {
                $st.FilaErros = [int]$st.FilaErros + 1
                & $marcarItem $st.Acao.Func 'erro' ([string]$st.TemaAtual.Danger)
            } else {
                $st.FilaOk = [int]$st.FilaOk + 1
                if ($resultado -eq 'aviso') { $st.FilaAvisos = [int]$st.FilaAvisos + 1 }
                & $marcarItem $st.Acao.Func 'ok' ([string]$st.TemaAtual.Sucesso)
            }
            & $anexarLog ("<<< $(Get-GuiTituloAcao $st.Acao): " + $(if ($resultado -eq 'erro') { 'falhou' } elseif ($resultado -eq 'aviso') { 'concluído com avisos' } else { 'concluído' }) + $tempoTxt) 'info'

            # Próxima ação da fila (ou encerra)
            $st.FilaIdx = [int]$st.FilaIdx + 1
            & $iniciarProximo
        }
        } catch {
            try { Write-Log ("Erro no acompanhamento da execução: " + $_.Exception.Message) -Type Error } catch { }
            Show-GuiHandlerError -Contexto 'Acompanhar execução' -ErroObj $_
        }
    })
    $timer.Start()

    # Fechar (X, Esc ou Alt+F4) com ação em andamento interromperia a função no meio (SFC, DISM...): pede confirmação.
    $window.Add_Closing({ param($s, $e)
        try {
            # Reentrada: outro pedido de fechamento enquanto o diálogo de confirmação está aberto não empilha outro diálogo
            if ($st.Fechando) { $e.Cancel = $true; return }
            # Janela filha aberta (confirmação de destrutivas, Personalizar...): fechar a principal por baixo deixaria o
            # ShowDialog da filha sem retorno. Traz a filha para a frente e não fecha.
            if ($window.OwnedWindows.Count -gt 0) {
                $e.Cancel = $true
                [void]$window.OwnedWindows[0].Activate()
                return
            }
            if ($st.Handle -or $st.Fila.Count -gt 0) {
                $st.Fechando = $true
                try {
                    $ok = Show-GuiConfirmacao -Titulo 'Execução em andamento' -Texto "Há uma ação em execução. Fechar agora pede à ação que pare, mas ela pode não parar na hora: programas externos que ela iniciou e aguarda (DISM, cleanmgr, OneDrive) podem continuar até terminarem sozinhos, e o Windows pode ficar em estado incompleto.`n`nSe a ação estiver esperando uma resposta em outra janela, feche essa janela: enquanto ela estiver aberta, o PowerShell continua em execução.`n`nDeseja fechar mesmo assim?" -TextoBotao 'Fechar e interromper' -Perigosa $true -Tema $st.TemaAtual -Dono $window
                } finally { $st.Fechando = $false }
                if (-not $ok) { $e.Cancel = $true }
            }
        } catch { Show-GuiHandlerError -Contexto 'Fechar a janela' -ErroObj $_ }
    })
    $window.Add_Closed({ param($s, $e)
        try { $timer.Stop() } catch { }
        if ($st.PS -and $st.Handle -and -not $st.Handle.IsCompleted) {
            # Ação ainda rodando (possivelmente parada numa janela do worker): Stop assíncrono. Dispose e Close esperariam o
            # pipeline terminar e travariam a interface (~30 s) se ele estivesse bloqueado num diálogo.
            try { [void]$st.PS.BeginStop($null, $null) } catch { Write-Verbose "Stop assíncrono falhou: $($_.Exception.Message)" }
        } else {
            try { if ($st.PS) { $st.PS.Dispose() } } catch { }
            try { if ($st.Worker) { $st.Worker.Close(); $st.Worker.Dispose() } } catch { }
        }
        try {
            $maximizada = ($window.WindowState -eq 'Maximized')
            if ($maximizada) {
                $st.Prefs.JanelaLargura = $window.RestoreBounds.Width
                $st.Prefs.JanelaAltura  = $window.RestoreBounds.Height
                $st.Prefs.JanelaX = $window.RestoreBounds.Left
                $st.Prefs.JanelaY = $window.RestoreBounds.Top
            } else {
                $st.Prefs.JanelaLargura = $window.Width
                $st.Prefs.JanelaAltura  = $window.Height
                $st.Prefs.JanelaX = $window.Left
                $st.Prefs.JanelaY = $window.Top
            }
            $st.Prefs.JanelaMaximizada = $maximizada
            $st.Prefs.UltimaCategoria = & $catAtual
            $st.Prefs.UltimaAcao = if ($st.Selecao) { $st.Selecao.Func } else { $null }
            Save-GuiPrefs -Prefs $st.Prefs
        } catch { }
    })

    # Reabre na última ação usada, se ainda existir e não estiver oculta
    if ($prefs.UltimaAcao) {
        foreach ($item in $lstAcoes.Items) {
            if ($item.Acao.Func -eq $prefs.UltimaAcao) { $lstAcoes.SelectedItem = $item; break }
        }
    }

    # Catálogo vazio: a janela abre assim mesmo, com a explicação na lista, no status e no log.
    if ($catalogo.Count -eq 0) {
        $txtListaVazia.Text = 'O catálogo de ações está vazio. Atualize o script principal (MaintenanceColegio.ps1) e abra a interface de novo.'
        $txtListaVazia.Visibility = 'Visible'
        $txtStatus.Text = 'Nenhuma ação disponível: catálogo vazio.'
        & $anexarLog '[Warning] O catálogo de ações veio vazio. Nada pode ser executado nesta janela.' 'aviso'
    }

    # Janela baixa (ex.: 1366x768 a 125%): o log abre recolhido para a fila e os parâmetros terem altura útil.
    & $ajustarAlturas
    if ([double]$window.Height -lt 760) { & $definirLogVisivel $false }

    & $anexarLog 'Interface gráfica iniciada. Selecione uma ação no catálogo ou uma rotina completa.' 'info'
    [void]$window.ShowDialog()
}

# ----------------------------------------------------------------------------
# Ponto de entrada: garante thread STA (WPF exige) e exibe a janela.
# ----------------------------------------------------------------------------
function Show-MaintenanceGui {
    param([string]$GuiPath)
    $staAtual = [System.Threading.Thread]::CurrentThread.GetApartmentState()
    if ($staAtual -eq [System.Threading.ApartmentState]::STA) {
        Invoke-MaintenanceGuiWindow
        return
    }

    Write-Log "Abrindo a interface gráfica em thread STA..." -Type Info
    if (-not $GuiPath -or -not (Test-Path -LiteralPath $GuiPath)) {
        Write-Log "Caminho do Gui.ps1 não encontrado para o modo STA. Abortando GUI." -Type Error
        return
    }
    $iss = New-GuiSessionState -Globais 'ScriptConfig','IsWindows11','defaultColors'
    $rs = [runspacefactory]::CreateRunspace($iss)
    $rs.ApartmentState = 'STA'
    $rs.ThreadOptions  = 'ReuseThread'
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript('param($p) . $p; Invoke-MaintenanceGuiWindow').AddArgument($GuiPath)
    try { $ps.Invoke() }
    finally { $ps.Dispose(); $rs.Close(); $rs.Dispose() }
}
