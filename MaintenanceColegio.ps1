#Requires -Version 5.1
#Requires -RunAsAdministrator
# (Obs.: #Requires vale quando o arquivo é executado como .ps1; na entrega via 'irm .../script | iex'
#  ele é ignorado — por isso a checagem manual de Administrador logo abaixo permanece.)

# Script Supremo de Manutenção 🛠️
# Descrição: Script para otimização, limpeza e configuração de sistemas Windows no ambiente do Colégio Mundo do Saber.
# Requisitos: PowerShell 5.1 ou superior, privilégios administrativos, cleanmgr configurado com /sageset:1.
# Iniciado em: $(Get-Date)

#region → PARÂMETROS DE EXECUÇÃO
[CmdletBinding()]
param (
    [Parameter(HelpMessage="Executa todas as rotinas de limpeza.")]
    [bool]$RunAllCleanup = $false,

    [Parameter(HelpMessage="Executa a remoção de Bloatware.")]
    [bool]$RunBloatwareRemoval = $false,

    [Parameter(HelpMessage="Aplica os ajustes de privacidade e registro.")]
    [bool]$RunPrivacyTweaks = $false,

    [Parameter(HelpMessage="Otimiza o desempenho de rede.")]
    [bool]$RunNetworkOptimization = $false,

    [Parameter(HelpMessage="Instala os aplicativos definidos.")]
    [bool]$RunAppInstallation = $false,

    [Parameter(HelpMessage="Executa diagnósticos do sistema.")]
    [bool]$RunDiagnostics = $false,

    [Parameter(HelpMessage="Cria um ponto de restauração do sistema antes de iniciar.")]
    [bool]$CreateRestorePoint = $false,

    [Parameter(HelpMessage="Força a remoção completa do OneDrive.")]
    [bool]$ForceOneDriveRemoval = $false,

    [Parameter(HelpMessage="Remove e desativa o Windows Copilot.")]
    [bool]$RemoveCopilot = $false,

    [Parameter(HelpMessage="Desativa o recurso Windows Recall.")]
    [bool]$DisableRecall = $false,

    [Parameter(HelpMessage="Executa o processo de atualização do Windows via PSWindowsUpdate.")]
    [bool]$RunWindowsUpdate = $false,

    [Parameter(HelpMessage="Aplica a configuração de plano de energia otimizado.")]
    [bool]$ApplyOptimizedPowerPlan = $false,

    [Parameter(HelpMessage="Modo simulacao: nao aplica alteracoes, apenas registra o que faria (alimenta os blocos de simulacao internos).")]
    [switch]$WhatIf,

    [Parameter(HelpMessage="Modo desatendido: executa a Rotina Colégio sem menu/prompts e encerra.")]
    [switch]$Unattended,

    [Parameter(HelpMessage="Abre a interface grafica (WPF) em vez do menu de texto. Ligado por padrao -- use -Gui:`$false pra cair no menu de texto classico.")]
    [switch]$Gui = $true
)
#endregion

#region → CONFIGURAÇÕES GLOBAIS E VARIÁVEIS INICIAIS

# ===============================
# SCRIPT SUPREMO DE MANUTENÇÃO 🛠️
# ===============================
# Iniciado em: $(Get-Date)
# Desenvolvido com sangue, café e PowerShell 💪

clear-host
Write-Host "-------------------------------------------------------------------------" 
Write-Host "| Script pra ajustes de notebooks do ambiente do Colégio Mundo do Saber |" 
Write-Host "-------------------------------------------------------------------------" 

# =========================================================================
# ⚙️ CONFIGURAÇÕES GLOBAIS E VARIÁVEIS INICIAIS
# =========================================================================

# Configurações globais do PowerShell
# ConfirmPreference fica no padrão do PowerShell: 'None' desligaria todas as confirmações e anularia o
# ShouldProcess das funções de remoção (ConfirmImpact='High').
# >>> Para rodar 100% silencioso de novo (como era antes), descomente a linha abaixo:
# $global:ConfirmPreference = 'None'
$global:ProgressPreference = 'Continue'
$global:ErrorActionPreference = 'Continue'
$global:WarningPreference = 'Continue'
$global:VerbosePreference = 'SilentlyContinue'
$global:DebugPreference = 'SilentlyContinue'

# Caminhos e níveis de log. São funções (e não variáveis) porque o runspace da GUI só copia funções
# com hífen no nome: assim os dois lados enxergam a mesma fonte.
function Get-SupremoPastaLogs { return 'C:\ScriptsLogs' }

function Get-SupremoLogPath { return "$(Get-SupremoPastaLogs)\$env:COMPUTERNAME-ScriptLog.log" }

function Get-SupremoBackupIPv6 { return "$(Get-SupremoPastaLogs)\ipv6_DisabledComponents.bak" }

function Get-SupremoBackupDns { return "$(Get-SupremoPastaLogs)\dns_backup.json" }

function Get-SupremoNiveisLog {
    # Tabela única dos níveis de log: Type (valor de -Type), Tag (texto no log em português) e Cor (console).
    return @(
        [pscustomobject]@{ Type = 'Info';     Tag = 'INFORMAÇÃO'; Cor = 'Cyan' }
        [pscustomobject]@{ Type = 'Success';  Tag = 'SUCESSO';    Cor = 'Green' }
        [pscustomobject]@{ Type = 'Warning';  Tag = 'AVISO';      Cor = 'Yellow' }
        [pscustomobject]@{ Type = 'Error';    Tag = 'ERRO';       Cor = 'Red' }
        [pscustomobject]@{ Type = 'Debug';    Tag = 'DEPURAÇÃO';  Cor = 'DarkGray' }
        [pscustomobject]@{ Type = 'Verbose';  Tag = 'VERBOSE';    Cor = 'Gray' }
        [pscustomobject]@{ Type = 'Critical'; Tag = 'CRÍTICO';    Cor = 'Magenta' }
    )
}

# Configurações do script
$ScriptConfig = @{
    Version = "2.4.0"
    LogFilePath = Get-SupremoLogPath
    ConfirmBeforeDestructive = $true
    Cleanup = @{
        CleanTemporaryFiles = $true
        CleanWUCache = $true
        OptimizeVolumes = $true
        PerformDeepSystemCleanup = $true
        ClearDNSCache = $true
        DisableMemoryDumps = $true
    }
    PrivacyTweaks = @{
        DisableTelemetry = $true
        DisableDiagnosticData = $true
        BlockTelemetryHosts = $true
        DisableLocationServices = $true
        DisableActivityHistory = $true
        DisableAdvertisingID = $true
        DisableCortana = $true
        DisableFeedbackRequests = $true
        DisableSuggestedContent = $true
        DisableAutoUpdatesStoreApps = $true
        DisableWidgets = $true
        DisableNewsAndInterests = $true
        DisableWifiSense = $true
    }
    GPORegistrySettings = @{
        EnableUpdateManagement = $true
        DisableAutoReboot = $true
        SetScheduledUpdateTime = $true
        DisableDriverUpdates = $true
        ConfigureEdge = $true
        ConfigureChrome = $true
        DisableWindowsTips = $true
    }
    UITweaks = @{
        EnableDarkMode = $true
        DisableTransparency = $true
        DisableAnimations = $true
        TaskbarAlignLeft = $true
        HideSearchBox = $true
        ShowDesktopIcons = $true
        HideDupliDrive = $true
        Hide3dObjects = $true
        HideOneDriveFolder = $true
        HideWidgetsButton = $true
        CenterTaskbar = $false
    }
}

# Windows 11 = build >= 22000 (usado por Grant-UITweaks e afins)
$global:IsWindows11 = ([Environment]::OSVersion.Version.Build -ge 22000)

Set-Content -Path $ScriptConfig.LogFilePath -Value "" -Encoding UTF8 -ErrorAction SilentlyContinue | Out-Null

# Configura TLS 1.2 para downloads seguros
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

# Cores para logs (a GUI copia este global para o runspace)
$global:defaultColors = @{}
foreach ($nivel in Get-SupremoNiveisLog) { $global:defaultColors[$nivel.Type] = $nivel.Cor }
Remove-Variable nivel

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # Write-Host (não Write-Log): esta checagem roda no load, ANTES da definição de Write-Log.
    Write-Host "Este script precisa ser executado como Administrador. Feche e execute o PowerShell como Administrador." -ForegroundColor Red
    Start-Sleep 5
    exit
}

# =========================================================================
# 📦 FUNÇÕES DE UTILIDADE E AUXILIARES (FUNDAMENTAL: Write-Log)
# =========================================================================
# 📝 Função de Log Personalizada 

# region → FUNÇÕES DE LOGGING

function Get-CmsPastaTecnologia {
    # Pasta compartilhada de Tecnologia (drivers e apps portáteis). Troque com a variável de ambiente CMS_TECNOLOGIA.
    if ($env:CMS_TECNOLOGIA) { return $env:CMS_TECNOLOGIA }
    return 'G:\Drives compartilhados\Tecnologia'
}

function Test-IsAdmin {
    # Verdadeiro se a sessão atual é Administrador (usada pelas pré-checagens e por Initialize-AcessoRemoto).
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-ModoSimulacao {
    # Verdadeiro se o -WhatIf foi pedido de qualquer forma: no comando da função (herdado em $WhatIfPreference),
    # no parâmetro do script ($script:WhatIf) ou pela GUI ($global:WhatIf).
    return [bool]($WhatIfPreference -or $script:WhatIf -or $global:WhatIf)
}

function Write-Log {
    param (
        [string]$Message,
        [string]$Type = "Info" # Pode ser Info, Error, Success, Warning, Debug, Critical
    )

    # Fonte única do caminho de log: $ScriptConfig.LogFilePath; no runspace da GUI ele pode faltar, então há o fallback.
    $logFilePath = if ($ScriptConfig -and $ScriptConfig.LogFilePath) { $ScriptConfig.LogFilePath } else { Get-SupremoLogPath }
    $logBaseDirectory = Split-Path $logFilePath -Parent

    try {
        if (-not (Test-Path $logBaseDirectory)) {
            New-Item -Path $logBaseDirectory -ItemType Directory -Force | Out-Null
            # Permissão de escrita explícita ao usuário atual: evita falha silenciosa de log por ACL herdada restritiva.
            try {
                $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
                $acl = Get-Acl $logBaseDirectory
                $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($currentUser, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
                $acl.AddAccessRule($rule)
                Set-Acl -Path $logBaseDirectory -AclObject $acl
            } catch {
                Write-Host "AVISO: diretório de log criado, mas não foi possível ajustar permissões: $($_.Exception.Message)" -ForegroundColor Yellow
            }
            Write-Host "Diretório de log '$logBaseDirectory' criado." -ForegroundColor DarkGreen
        }
    } catch {
        # Se falhar ao criar o diretório, logar isso no console (não há arquivo de log ainda)
        Write-Host "ERRO CRÍTICO: Não foi possível criar o diretório de log '$logBaseDirectory'. As mensagens serão apenas no console. Verifique se o script está rodando como Administrador e se há permissões de escrita. Erro: $($_.Exception.Message)" -ForegroundColor Red
        # Definir logFilePath para nulo para evitar tentativas futuras de escrita no arquivo
        $logFilePath = $null
    }

    $nivel = Get-SupremoNiveisLog | Where-Object { $_.Type -eq $Type } | Select-Object -First 1
    # Tipo desconhecido: usa o próprio texto em maiúsculas
    $tipoPortugues = if ($nivel) { $nivel.Tag } else { $Type.ToUpper() }

    # Conta erros para a Rotina Colégio saber se uma etapa falhou de verdade (não só se lançou exceção)
    if ($tipoPortugues -eq 'ERRO' -or $tipoPortugues -eq 'CRÍTICO') { $script:ColegioErrosLog = [int]$script:ColegioErrosLog + 1 }

    $timestamp = (Get-Date).ToString("dd/MM/yyyy HH:mm:ss")

    $logEntry = "[$timestamp] [$tipoPortugues] $Message"

    if ($null -ne $logFilePath) {
        try {
            Add-Content -Path $logFilePath -Value $logEntry -ErrorAction Stop
        } catch {
            # Se a escrita no arquivo falhar (ex: arquivo bloqueado ou permissão negada),
            # loga a falha no console em vermelho.
            Write-Host "Falha ao escrever no arquivo de log '$logFilePath'. Verifique permissões ou se o arquivo está bloqueado. Erro: $($_.Exception.Message). Mensagem: $logEntry" -ForegroundColor Red
        }
    }

    # Cor do console: a do nível; 'Gray' se o tipo não for encontrado
    $consoleColor = if ($nivel) {
        $nivel.Cor
    } elseif ($Type -as [System.ConsoleColor]) {
        # Chamadas legadas passam o nome da cor (Blue, Yellow, Green...) no lugar de -Type
        [System.ConsoleColor]$Type
    } else {
        'Gray'
    }

    Write-Host $logEntry -ForegroundColor $consoleColor
}

# endregion

# --- Funções Auxiliares de Interação ---

function Suspend-Script {
    Write-Log "Pressione ENTER para continuar..." -Type Info
    do {
        $key = [System.Console]::ReadKey($true)
    } until ($key.Key -eq 'Enter')
}

function Show-SuccessMessage {
    Write-Log "✅ Tarefa concluída com sucesso!" -Type Success
}

function Test-RequiredFunctions {
    param (
        [string[]]$FunctionList
    )
    Write-Log "🔎 Verificando funções exigidas pelo script..." -Type Info
    $allGood = $true

    foreach ($func in $FunctionList) {
        if (Get-Command $func -ErrorAction SilentlyContinue) {
            Write-Log "✅ $func" -Type Success
        } else {
            Write-Log "❌ $func (não encontrada)" -Type Error
            $allGood = $false
        }
    }

    if (-not $allGood) {
        Write-Log "`n❗ Algumas funções estão faltando. O script pode falhar!" -Type Warning 
        # throw "Funções ausentes detectadas. Corrija antes de continuar."
    } else {
        Write-Log "`n✔️ Todas as funções estão disponíveis. Continuando execução..." -Type Info 
    }
}

function Update-SystemErrorMessage {
    param (
        [string]$Message
    )
    $translated = $Message
    switch -Wildcard ($Message) {
        "*Attempted to perform an unauthorized operation.*" {
            $translated = "Tentativa de realizar uma operação não autorizada. Verifique permissões."
        }
        "*Index operation failed; the array index evaluated to null.*" {
            $translated = "Falha na operação de índice; o índice da matriz avaliou como nulo."
        }
        "*The specified service does not exist as an installed service.*" {
            $translated = "O serviço especificado não existe como um serviço instalado."
        }
        "*The service has not been started.*" {
            $translated = "O serviço não foi iniciado."
        }
    }
    return $translated
}

#endregion

#region → FUNÇÕES ORQUESTRADORAS

function New-SupremoEtapa {
    # Fábrica única de etapa (usada pelas sequências dos orquestradores e por Get-ColegioEtapas).
    [CmdletBinding()]
    param($Grupo, $Nome, [Parameter(Mandatory)]$Funcao, $Parametros = $null, [bool]$Rede = $false)
    [pscustomobject]@{ Grupo = $Grupo; Nome = $Nome; Funcao = $Funcao; Args = $Parametros; PrecisaRede = $Rede }
}

function Get-SupremoSequencia {
    # Lista ordenada de etapas de cada orquestrador (Invoke-*). Um item é o nome da função ou um
    # hashtable @{ Funcao = ...; Parametros = @{...} } quando a função recebe parâmetros.
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('Cleanup', 'Bloatware', 'Diagnose', 'Tweaks', 'Network', 'AppsAndTools', 'Undo', 'UndoFinal')][string]$Nome)
    $itens = switch ($Nome) {
        # Clear-DeepSystemCleanup, Clear-Prefetch, Clear-PrintSpooler, Clear-TemporaryFiles, Clear-WUCache,
        # Clear-WinSxS, Remove-WindowsOld e New-ChkDsk já rodam dentro de Grant-Cleanup (sem repetir aqui).
        'Cleanup' { 'Clear-EmptyFilesAndFolders', 'Grant-Cleanup', 'Backup-Registry', 'Disable-SMBv1', 'Invoke-DISM-Scan', 'Invoke-SFC-Scan' }
        'Bloatware' {
            'Grant-PrivacyAndBloatwarePrevention', 'Remove-SystemBloatware', 'Disable-UnnecessaryServices',
            'Disable-WindowsRecall', 'Remove-OneDrive-AndRestoreFolders', 'Remove-WindowsOld'
        }
        'Diagnose' { 'Invoke-All-DiagnosticsAdvanced', 'Show-DiskUsage', 'Show-SystemInfo', 'Test-Memory' }
        # Rename-Notebook não entra: exige -NovoNome (use o menu manual).
        # Show-AutoLoginMenu não entra (interativo, grava senha no registro): fica só no menu manual.
        'Tweaks' {
            'Grant-GPORegistrySettings', 'Grant-UITweaks', 'Disable-ActionCenter-Notifications', 'Enable-ClassicContextMenu',
            'Enable-ClipboardHistory', 'Enable-DarkTheme', 'Enable-OtherMicrosoftUpdates', 'Enable-PrivacyHardening',
            'Enable-RestartAppsAfterReboot', 'Disable-SMBv1', 'Enable-Sudo', 'Enable-TaskbarEndTask', 'Enable-TaskbarSeconds',
            'Enable-WindowsHardening', 'Enable-WindowsUpdateFast', 'Grant-ControlPanelTweaks', 'Grant-ExtraTweaks',
            'Grant-HardenOfficeMacros', 'Grant-PrivacyTweaks',
            @{ Funcao = 'Grant-WindowsUpdates'; Parametros = @{ Modo = 'Criticas' } },
            @{ Funcao = 'New-FolderForced'; Parametros = @{ Path = 'C:\SCript' } },
            'New-SystemRestorePoint', 'Optimize-ExplorerPerformance', 'Optimize-NetworkPerformance', 'Optimize-Volumes',
            'Grant-SystemOptimizations', 'Set-OptimizedPowerPlan', 'Set-PerformanceTheme', 'Set-VisualPerformance'
        }
        'Network' {
            'Add-WiFiNetwork', 'Clear-ARP', 'Clear-DNS', 'Clear-PrintSpooler', 'Disable-IPv6', 'Install-NetworkPrinters',
            'Invoke-All-NetworkAdvanced', 'Set-DnsGoogleCloudflare', 'Show-NetworkInfo', 'Test-InternetSpeed'
        }
        'AppsAndTools' { 'Install-Applications', 'Update-PowerShell', 'Update-WindowsAndDrivers' }
        'Undo' {
            'Grant-ActionCenter-Notifications', 'Restore-ControlPanelTweaks', 'Restore-DefaultIPv6', 'Restore-DefaultUAC',
            'Restore-OfficeMacros', 'Restore-OneDrive'
        }
        # Depois da restauração condicional do registro (feita em Invoke-Undo).
        'UndoFinal' { 'Restore-VisualPerformanceDefault' }
    }
    foreach ($i in $itens) {
        if ($i -is [hashtable]) { New-SupremoEtapa -Funcao $i.Funcao -Parametros $i.Parametros }
        else { New-SupremoEtapa -Funcao $i }
    }
}

function Invoke-SupremoSequencia {
    # Executa cada etapa dentro do próprio try/catch: a falha de uma é registrada e a seguinte continua.
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('Cleanup', 'Bloatware', 'Diagnose', 'Tweaks', 'Network', 'AppsAndTools', 'Undo', 'UndoFinal')][string]$Nome)
    foreach ($etapa in @(Get-SupremoSequencia -Nome $Nome)) {
        $f = $etapa.Funcao
        $parametros = if ($etapa.Args) { $etapa.Args } else { @{} }
        try { & $f @parametros -ErrorAction Stop } catch { Write-Log "ERRO: Falha em ${f}: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error }
    }
}

function Invoke-Cleanup {
    Write-Log "Iniciando o orquestrador de Limpeza e Manutenção Completa..." -Type Info

    Invoke-SupremoSequencia -Nome Cleanup

    Write-Log "Todas as rotinas de limpeza e manutenção foram concluídas pelo orquestrador." -Type Success

    Show-CleanupReport   # relatório de espaço liberado (usa a baseline do pré-flight)
    Show-SuccessMessage
}

function Invoke-Bloatware {
    Write-Log "Iniciando o orquestrador de Bloatwares..." -Type Info

    Invoke-SupremoSequencia -Nome Bloatware

    Write-Log "Todas as rotinas de bloatware foram concluídas pelo orquestrador." -Type Success

    Show-SuccessMessage
}

function Invoke-Diagnose {
    Write-Log "Iniciando o orquestrador de Diagnósticos..." -Type Info

    Invoke-SupremoSequencia -Nome Diagnose

    Write-Log "Todas as rotinas de diagnósticos foram concluídas pelo orquestrador." -Type Success

    Show-SuccessMessage
}

function Invoke-Tweaks {
    Write-Log "Iniciando o orquestrador de Tweaks..." -Type Info

    Invoke-SupremoSequencia -Nome Tweaks

    Write-Log "Todas as rotinas de tweaks foram concluídas pelo orquestrador." -Type Success

    Show-SuccessMessage
}

function Invoke-NetworkUtilities {
    Write-Log "Iniciando o orquestrador de Redes..." -Type Info

    Invoke-SupremoSequencia -Nome Network

    Write-Log "Todas as rotinas de redes foram concluídas pelo orquestrador." -Type Success

    Show-SuccessMessage
}

# IMPLEMENTAÇÃO (antes era função-fantasma, chamada em Show-AppsMenu 'Z' mas nunca definida).
# Orquestrador da categoria "Instalação e Ferramentas", no mesmo padrão dos demais Invoke-*.
function Invoke-AppsAndTools {
    Write-Log "Iniciando o orquestrador de Instalação e Ferramentas..." -Type Info

    Invoke-SupremoSequencia -Nome AppsAndTools

    Write-Log "Todas as rotinas de instalação e ferramentas foram concluídas pelo orquestrador." -Type Success

    Show-SuccessMessage
}

function Invoke-Undo {
    # Restauração do registro só ocorre se um caminho de backup for informado (sem Read-Host).
    param([string]$BkpPath)
    Write-Log "Iniciando o orquestrador de Restauração..." -Type Info

    Invoke-SupremoSequencia -Nome Undo
    if ($BkpPath -and (Test-Path -LiteralPath $BkpPath)) {
        try {
            Restore-Registry -BkpPath $BkpPath -ErrorAction Stop
            Write-Log "Restauração do registro executada a partir de: $BkpPath" -Type Info
        } catch { Write-Log "ERRO: Falha em Restore-Registry: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error }
    } elseif ($BkpPath) {
        Write-Log "AVISO: Caminho de backup do registro não encontrado ('$BkpPath'). Restauração do registro NÃO executada." -Type Warning
    } else {
        Write-Log "Restauração do registro ignorada: nenhum caminho de backup informado (-BkpPath)." -Type Info
    }
    Invoke-SupremoSequencia -Nome UndoFinal

    Write-Log "Orquestrador de restauração finalizado (consulte as linhas acima para o que foi desfeito ou ignorado)." -Type Success

    Show-SuccessMessage
}

function Test-ColegioInternet {
    # Teste rápido de internet (TCP 443 em github.com, limite de 3 segundos). Não depende de ICMP.
    try {
        $cliente = New-Object System.Net.Sockets.TcpClient
        $pedido = $cliente.BeginConnect('github.com', 443, $null, $null)
        $ok = $pedido.AsyncWaitHandle.WaitOne(3000, $false) -and $cliente.Connected
        $cliente.Close()
        return [bool]$ok
    }
    catch { return $false }
}

function Test-ColegioPreRequisitos {
    # Pré-checagem antes da Rotina Colégio. Falhas impedem a rotina; avisos só informam.
    # Falha: sem administrador, menos de 5 GB livres no disco do sistema, ou na bateria abaixo de 30%.
    # Aviso: sem internet (etapas que precisam de rede são puladas) e reinício pendente.
    [CmdletBinding()]
    param()
    $falhas = @(); $avisos = @()

    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $admin) { $falhas += 'Execute como administrador.' }

    $letra = $env:SystemDrive.TrimEnd(':')
    $livre = (Get-PSDrive -Name $letra -ErrorAction SilentlyContinue).Free
    if ($null -ne $livre -and $livre -lt 5GB) { $falhas += ('Pouco espaço livre em {0}: ({1:N1} GB). São necessários 5 GB.' -f $letra, ($livre / 1GB)) }

    $bateria = Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($bateria -and $bateria.BatteryStatus -eq 1 -and $bateria.EstimatedChargeRemaining -lt 30) {
        $falhas += "Bateria em $($bateria.EstimatedChargeRemaining)% e sem carregador. Conecte o carregador."
    }

    $internet = Test-ColegioInternet
    if (-not $internet) { $avisos += 'Sem internet: as etapas que precisam de rede serão puladas.' }

    $pendente = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
                [bool](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
    if ($pendente) { $avisos += 'Há um reinício pendente do Windows. Reinicie assim que a rotina terminar.' }

    return [pscustomobject]@{ Ok = ($falhas.Count -eq 0); Falhas = $falhas; Avisos = $avisos; Internet = $internet; ReinicioPendente = [bool]$pendente }
}

function Get-ColegioEtapas {
    # Fonte única das etapas da Rotina Colégio, na ordem de execução. A rotina e a GUI usam esta lista.
    # Ordem: segurança, rede, atualizações, apps, remoções, privacidade, ajustes, personalização, limpeza (por último), relatório.
    # Fora da rotina por decisão: Grant-ExtraTweaks, Set-DnsGoogleCloudflare e Grant-HardenOfficeMacros.
    # Opcionais: -Wifi (abre janela de senha), -Apps (abre o seletor de apps) e -Personalizacao (gostos pessoais).
    [CmdletBinding()]
    param([switch]$Wifi, [switch]$Apps, [switch]$Personalizacao)
    $lista = New-Object System.Collections.Generic.List[object]
    $lista.Add((New-SupremoEtapa 'Segurança' 'Ponto de restauração' 'New-SystemRestorePoint'))
    $lista.Add((New-SupremoEtapa 'Segurança' 'Backup do registro' 'Backup-Registry'))
    if ($Wifi) { $lista.Add((New-SupremoEtapa 'Rede' 'Wi-Fi VemProMundo - Adm' 'Add-WiFiNetwork')) }
    $lista.Add((New-SupremoEtapa 'Atualizações' 'Outros produtos Microsoft' 'Enable-OtherMicrosoftUpdates'))
    $lista.Add((New-SupremoEtapa 'Atualizações' 'Windows Update acelerado' 'Enable-WindowsUpdateFast'))
    $lista.Add((New-SupremoEtapa 'Atualizações' 'Atualizações críticas do Windows' 'Grant-WindowsUpdates' @{ Modo = 'Criticas' } $true))
    if ($Apps) { $lista.Add((New-SupremoEtapa 'Apps' 'Instalar aplicativos' 'Install-Applications' $null $true)) }
    $lista.Add((New-SupremoEtapa 'Remoções' 'OneDrive' 'Remove-OneDrive-AndRestoreFolders'))
    $lista.Add((New-SupremoEtapa 'Remoções' 'Bloatware padrão' 'Remove-SystemBloatware'))
    $lista.Add((New-SupremoEtapa 'Remoções' 'Windows Recall' 'Disable-WindowsRecall'))
    $lista.Add((New-SupremoEtapa 'Privacidade e segurança' 'Privacidade' 'Set-PrivacyBaseline'))
    $lista.Add((New-SupremoEtapa 'Privacidade e segurança' 'Notificações da Central de Ações' 'Disable-ActionCenter-Notifications'))
    $lista.Add((New-SupremoEtapa 'Privacidade e segurança' 'IPv6' 'Disable-IPv6'))
    $lista.Add((New-SupremoEtapa 'Privacidade e segurança' 'Serviços desnecessários' 'Disable-UnnecessaryServices'))
    $lista.Add((New-SupremoEtapa 'Privacidade e segurança' 'SMBv1' 'Disable-SMBv1'))
    $lista.Add((New-SupremoEtapa 'Privacidade e segurança' 'Reforço do Windows' 'Enable-WindowsHardening'))
    $lista.Add((New-SupremoEtapa 'Privacidade e segurança' 'GPO e registro' 'Grant-GPORegistrySettings'))
    $lista.Add((New-SupremoEtapa 'Ajustes' 'Painel de controle' 'Grant-ControlPanelTweaks'))
    $lista.Add((New-SupremoEtapa 'Ajustes' 'Interface' 'Grant-UITweaks'))
    $lista.Add((New-SupremoEtapa 'Ajustes' 'Otimizações do sistema' 'Grant-SystemOptimizations'))
    $lista.Add((New-SupremoEtapa 'Ajustes' 'Explorer' 'Optimize-ExplorerPerformance'))
    $lista.Add((New-SupremoEtapa 'Ajustes' 'Desempenho de rede' 'Optimize-NetworkPerformance'))
    $lista.Add((New-SupremoEtapa 'Ajustes' 'Plano de energia' 'Set-OptimizedPowerPlan'))
    $lista.Add((New-SupremoEtapa 'Ajustes' 'Efeitos visuais' 'Set-VisualPerformance'))
    $lista.Add((New-SupremoEtapa 'Ajustes' 'Tema de desempenho' 'Set-PerformanceTheme'))
    $lista.Add((New-SupremoEtapa 'Ajustes' 'Reabrir apps após reiniciar' 'Enable-RestartAppsAfterReboot'))
    if ($Personalizacao) {
        $lista.Add((New-SupremoEtapa 'Personalização' 'Menu de contexto clássico' 'Enable-ClassicContextMenu'))
        $lista.Add((New-SupremoEtapa 'Personalização' 'Histórico da área de transferência' 'Enable-ClipboardHistory'))
        $lista.Add((New-SupremoEtapa 'Personalização' 'Tema escuro' 'Enable-DarkTheme'))
        $lista.Add((New-SupremoEtapa 'Personalização' 'sudo do Windows' 'Enable-Sudo'))
        $lista.Add((New-SupremoEtapa 'Personalização' 'Finalizar tarefa na barra' 'Enable-TaskbarEndTask'))
        $lista.Add((New-SupremoEtapa 'Personalização' 'Segundos no relógio' 'Enable-TaskbarSeconds'))
    }
    $lista.Add((New-SupremoEtapa 'Limpeza' 'Arquivos e pastas vazios' 'Clear-EmptyFilesAndFolders'))
    $lista.Add((New-SupremoEtapa 'Limpeza' 'Limpeza completa' 'Grant-Cleanup'))
    $lista.Add((New-SupremoEtapa 'Relatório' 'Informações de rede' 'Show-NetworkInfo'))
    return $lista.ToArray()
}

function Show-ColegioEtapas {
    # Mostra, sem executar nada, as etapas que a Rotina Colégio rodaria (mesma lista usada pela rotina).
    [CmdletBinding()]
    param([switch]$Wifi, [switch]$Apps, [switch]$Personalizacao)
    $etapas = Get-ColegioEtapas -Wifi:$Wifi -Apps:$Apps -Personalizacao:$Personalizacao
    $n = 0
    foreach ($e in $etapas) {
        $n++
        $rede = if ($e.PrecisaRede) { ' (precisa de internet)' } else { '' }
        Write-Log -Message ('{0,2}. [{1}] {2} -> {3}{4}' -f $n, $e.Grupo, $e.Nome, $e.Funcao, $rede) -Type Info
    }
    Write-Log -Message ("{0} etapas. Fora da rotina: Grant-ExtraTweaks, Set-DnsGoogleCloudflare e Grant-HardenOfficeMacros." -f $etapas.Count) -Type Info
}

function Invoke-RotinaEtapas {
    # Executa uma lista de etapas e registra o resultado real de cada uma (OK, FALHOU, PULADA, SIMULADA, AUSENTE).
    # Uma etapa conta como FALHOU se lançar exceção ou se escrever erros no log durante a execução.
    # Em simulação (-WhatIf), a função é chamada com -WhatIf quando suporta; senão a etapa só é listada como SIMULADA.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Etapas,
        [string]$Titulo = 'Rotina',
        [bool]$Internet = $true
    )
    $simulacao = Test-ModoSimulacao
    $resultados = @()
    $total = $Etapas.Count
    $n = 0
    foreach ($e in $Etapas) {
        $n++
        $r = [pscustomobject]@{ Ordem = $n; Grupo = $e.Grupo; Etapa = $e.Nome; Funcao = $e.Funcao; Status = 'OK'; Segundos = 0.0; Detalhe = '' }
        Write-Log -Message ("[{0}/{1}] {2}: {3}" -f $n, $total, $e.Grupo, $e.Nome) -Type Info
        $cmd = Get-Command $e.Funcao -CommandType Function -ErrorAction SilentlyContinue
        if (-not $cmd) {
            $r.Status = 'AUSENTE'; $r.Detalhe = "função $($e.Funcao) não existe"
            Write-Log -Message "Etapa '$($e.Nome)': $($r.Detalhe)." -Type Error
            $resultados += $r; continue
        }
        if ($e.PrecisaRede -and -not $Internet) {
            $r.Status = 'PULADA'; $r.Detalhe = 'sem internet'
            Write-Log -Message "Etapa '$($e.Nome)' pulada: sem internet." -Type Warning
            $resultados += $r; continue
        }
        $splat = @{}
        if ($e.Args) { foreach ($k in $e.Args.Keys) { $splat[$k] = $e.Args[$k] } }
        if ($simulacao) {
            if ($cmd.Parameters.ContainsKey('WhatIf')) { $splat['WhatIf'] = $true }
            else {
                $r.Status = 'SIMULADA'; $r.Detalhe = 'sem suporte a -WhatIf: não executada'
                $resultados += $r; continue
            }
        }
        $errosAntes = [int]$script:ColegioErrosLog
        $relogio = [System.Diagnostics.Stopwatch]::StartNew()
        try { & $e.Funcao @splat | Out-Null }
        catch { $r.Status = 'FALHOU'; $r.Detalhe = $_.Exception.Message }
        $relogio.Stop()
        $r.Segundos = [math]::Round($relogio.Elapsed.TotalSeconds, 1)
        $novosErros = [int]$script:ColegioErrosLog - $errosAntes
        if ($r.Status -eq 'OK' -and $novosErros -gt 0 -and -not $simulacao) { $r.Status = 'FALHOU'; $r.Detalhe = "$novosErros erro(s) no log" }
        $resultados += $r
    }

    # Tabela final: no log e na tela
    Write-Log -Message "Resumo da $($Titulo):" -Type Info
    foreach ($r in $resultados) {
        $tipo = switch ($r.Status) { 'OK' { 'Success' } 'FALHOU' { 'Error' } 'AUSENTE' { 'Error' } default { 'Warning' } }
        $detalhe = if ($r.Detalhe) { " ($($r.Detalhe))" } else { '' }
        Write-Log -Message ('{0,-8} {1}: {2} [{3}s]{4}' -f $r.Status, $r.Grupo, $r.Etapa, $r.Segundos, $detalhe) -Type $tipo
    }
    $ok = @($resultados | Where-Object Status -eq 'OK').Count
    $falhou = @($resultados | Where-Object { $_.Status -in 'FALHOU', 'AUSENTE' }).Count
    $puladas = @($resultados | Where-Object { $_.Status -in 'PULADA', 'SIMULADA' }).Count
    Write-Log -Message "Total: $ok OK, $falhou com falha, $puladas puladas ou simuladas, de $total etapas." -Type Info
    $script:ColegioUltimoResultado = $resultados
    return $resultados
}

function Invoke-Colegio {
    [CmdletBinding(SupportsShouldProcess = $true)]
    # Rotina Colégio: pré-checagem, depois as etapas de Get-ColegioEtapas na ordem
    # (ponto de restauração, backup do registro, atualizações, remoções, privacidade, ajustes, limpeza por último).
    # Sem parâmetros é desatendida: -Wifi (janela de senha), -Apps (seletor de apps) e -Personalizacao são opcionais.
    # Termina com a tabela de resultado por etapa e o caminho do log. Nunca reinicia sozinha.
    param(
        [switch]$Wifi,
        [switch]$Apps,
        [switch]$Personalizacao,
        [switch]$IgnorarPreChecagem
    )
    Write-Log "Iniciando rotina completa de manutenção do Colégio..." -Type Info

    $pre = Test-ColegioPreRequisitos
    foreach ($a in $pre.Avisos) { Write-Log -Message "AVISO: $a" -Type Warning }
    if (-not $pre.Ok -and -not $IgnorarPreChecagem) {
        foreach ($f in $pre.Falhas) { Write-Log -Message "Pré-checagem: $f" -Type Error }
        Write-Log "Rotina cancelada pela pré-checagem. Nada foi alterado. Use -IgnorarPreChecagem para forçar." -Type Warning
        return
    }

    $etapas = Get-ColegioEtapas -Wifi:$Wifi -Apps:$Apps -Personalizacao:$Personalizacao
    $resultados = Invoke-RotinaEtapas -Etapas $etapas -Titulo 'Rotina Colégio' -Internet:$pre.Internet

    $falhas = @($resultados | Where-Object { $_.Status -in 'FALHOU', 'AUSENTE' }).Count
    if ($pre.ReinicioPendente -or $resultados.Count -gt 0) {
        Write-Log "Reinicie o computador quando possível para concluir as alterações (a rotina não reinicia sozinha)." -Type Info
    }
    $logCaminho = if ($ScriptConfig -and $ScriptConfig.LogFilePath) { $ScriptConfig.LogFilePath } else { Get-SupremoLogPath }
    Write-Log "Log completo em: $logCaminho" -Type Info
    if ($falhas -eq 0) { Write-Log "Todas as etapas da Rotina Colégio concluíram sem falhas." -Type Success; Show-SuccessMessage }
    else { Write-Log "A Rotina Colégio terminou com $falhas etapa(s) com falha. Veja o resumo acima." -Type Warning }
}

#endregion

#region → FUNÇÕES DE LIMPEZA E OTIMIZAÇÃO (AJUSTADAS)

function Clear-TemporaryFiles {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Iniciando limpeza de arquivos temporários..." -Type Info
    $activity = "Limpeza de Arquivos Temporários"
    $currentStep = 1
    $totalSteps = 2

    if ($PSCmdlet.ShouldProcess("arquivos temporários", "limpar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Verificando configuração do cleanmgr e executando..." -PercentComplete (($currentStep / $totalSteps) * 100)
            Write-Log "Configurando o perfil do cleanmgr e executando /sagerun:1 (pode levar vários minutos, por favor aguarde)..." -Type Warning # Aviso mais proeminente
            if (-not (Test-ModoSimulacao)) {
                # Verifica se o perfil 1 existe, senão configura
                $cleanMgrReg = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches"
                # Sem diálogo: o /sageset abriria a janela de configuração e travaria oculto.
                # Em vez disso, marca StateFlags0001 nas categorias seguras (só se o perfil 1 ainda não existir).
                $jaConfigurado = Get-ChildItem $cleanMgrReg -ErrorAction SilentlyContinue | Where-Object {
                    $null -ne (Get-ItemProperty -LiteralPath $_.PSPath -Name 'StateFlags0001' -ErrorAction SilentlyContinue).StateFlags0001 }
                if (-not $jaConfigurado) {
                    Write-Log "Configurando perfil 1 do cleanmgr (StateFlags0001) por registro..." -Type Info
                    foreach ($nome in 'Temporary Files','Thumbnail Cache','Recycle Bin','Downloaded Program Files') {
                        if (Test-Path "$cleanMgrReg\$nome") { Set-ItemProperty -Path "$cleanMgrReg\$nome" -Name 'StateFlags0001' -Value 2 -Type DWord -ErrorAction SilentlyContinue }
                    }
                }
                Write-Log "Executando cleanmgr /sagerun:1 (tempo limite de 30 minutos)..." -Type Info
                $process = Start-Process -FilePath "cleanmgr.exe" -ArgumentList "/sagerun:1" -WindowStyle Hidden -PassThru
                if (-not $process.WaitForExit(1800000)) {
                    try { $process.Kill() } catch { }
                    Write-Log "AVISO: cleanmgr excedeu 30 minutos e foi encerrado." -Type Warning
                } elseif ($process.ExitCode -ne 0) {
                    Write-Log "AVISO: cleanmgr /sagerun:1 pode ter terminado com erros (código de saída: $($process.ExitCode))." -Type Warning
                }
            } else {
                Write-Log "Modo WhatIf: cleanmgr /sageset:1 e /sagerun:1 seriam executados." -Type Debug
            }
            $currentStep++

            Grant-WriteProgress -Activity $activity -Status "Removendo arquivos temporários adicionais..." -PercentComplete (($currentStep / $totalSteps) * 100)
            Write-Log "Removendo arquivos temporários adicionais ($env:TEMP e $env:SystemRoot\Temp) - isso pode demorar um pouco..." -Type Info # Aviso adicional
            $tempPaths = @(
                "$env:TEMP\*",
                "$env:SystemRoot\Temp\*"
            )
            foreach ($path in $tempPaths) {
                if (Test-Path $path) {
                    Write-Log "Removendo itens em $path" -Type Debug
                    if (-not (Test-ModoSimulacao)) {
                        # Iterar e remover individualmente para lidar melhor com arquivos em uso
                        Get-ChildItem -Path $path -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
                            try {
                                Remove-Item $_.FullName -Force -ErrorAction Stop
                            } catch {
                                Write-Log "AVISO: Não foi possível remover '$($_.FullName)': $($_.Exception.Message)" -Type Warning
                            }
                        }
                    } else {
                        Write-Log "Modo WhatIf: Itens em $path seriam removidos." -Type Debug
                    }
                }
            }
            Write-Log "Limpeza de temporários concluída." -Type Success
        } catch {
            Write-Log "ERRO ao limpar arquivos temporários: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Clear-EmptyFilesAndFolders {
    <#
    .SYNOPSIS
        Detecta e remove arquivos de 0 byte e pastas vazias dentro dos caminhos informados.
    .DESCRIPTION
        Por segurança, age APENAS nos caminhos passados em -Path (padrão: pastas de
        temporários — nunca o disco inteiro). Pula symlinks/junctions (ReparsePoint),
        protege marcadores legítimos de 0 byte (.gitkeep, desktop.ini, etc.) e remove as
        pastas vazias de baixo pra cima, em várias passadas (uma pasta pode ficar vazia
        só depois que a subpasta vazia é removida). Suporta -WhatIf/-Confirm.
    .PARAMETER Path
        Lista de pastas-raiz onde procurar. Padrão: $env:TEMP e $env:SystemRoot\Temp.
    .PARAMETER IncludeEmptyFiles
        Se $true (padrão), também remove arquivos de 0 byte. Se $false, só pastas vazias.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string[]]$Path = @("$env:TEMP", "$env:SystemRoot\Temp"),
        [switch]$IncludeEmptyFiles = $true
    )
    Write-Log "Iniciando detecção e remoção de arquivos e pastas vazias..." -Type Info
    $activity = "Limpeza de Arquivos e Pastas Vazias"

    # Arquivos de 0 byte que NUNCA devem ser removidos (marcadores/config legítimos)
    $protectedFileNames = @('.gitkeep', '.keep', '.placeholder', 'desktop.ini', 'index.php', 'index.html')

    if ($PSCmdlet.ShouldProcess(($Path -join ', '), "remover arquivos e pastas vazias")) {
        $filesRemoved   = 0
        $foldersRemoved = 0

        foreach ($root in $Path) {
            if (-not (Test-Path -LiteralPath $root)) {
                Write-Log "Caminho não encontrado, ignorando: $root" -Type Warning
                continue
            }
            Write-Log "Analisando: $root" -Type Info

            try {
                # --- ETAPA 1: remover arquivos de 0 byte ---
                if ($IncludeEmptyFiles) {
                    Grant-WriteProgress -Activity $activity -Status "Procurando arquivos vazios em $root..." -PercentComplete 30
                    Get-ChildItem -LiteralPath $root -File -Recurse -Force -ErrorAction SilentlyContinue |
                        Where-Object {
                            $_.Length -eq 0 -and
                            -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and
                            ($protectedFileNames -notcontains $_.Name)
                        } | ForEach-Object {
                            try {
                                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop
                                $filesRemoved++
                            } catch {
                                Write-Log "AVISO: arquivo vazio não removido '$($_.FullName)': $($_.Exception.Message)" -Type Warning
                            }
                        }
                }

                # --- ETAPA 2: remover pastas vazias (de baixo pra cima, em passadas) ---
                Grant-WriteProgress -Activity $activity -Status "Procurando pastas vazias em $root..." -PercentComplete 70
                $passada = 0
                do {
                    $removidasNestaPassada = 0
                    $vazias = Get-ChildItem -LiteralPath $root -Directory -Recurse -Force -ErrorAction SilentlyContinue |
                        Where-Object {
                            -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and
                            ((Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue | Measure-Object).Count -eq 0)
                        } | Sort-Object { $_.FullName.Length } -Descending

                    foreach ($dir in $vazias) {
                        try {
                            Remove-Item -LiteralPath $dir.FullName -Force -ErrorAction Stop
                            $foldersRemoved++
                            $removidasNestaPassada++
                        } catch {
                            Write-Log "AVISO: pasta vazia não removida '$($dir.FullName)': $($_.Exception.Message)" -Type Warning
                        }
                    }
                    $passada++
                } while ($removidasNestaPassada -gt 0 -and $passada -lt 10)

            } catch {
                Write-Log "ERRO ao limpar vazios em '$root': $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
            }
        }

        Write-Log "Limpeza de vazios concluída. Arquivos de 0 byte removidos: $filesRemoved | Pastas vazias removidas: $foldersRemoved" -Type Success
        Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
    }
}

function Remove-DuplicateFiles {
    <#
    .SYNOPSIS
        Encontra e remove (ou move para revisão) arquivos duplicados em pastas e subpastas.
    .DESCRIPTION
        Conteúdo baseado no script pessoal do Regnon (Dedup-Hash-Mover.ps1, em
        Softwares\PowerShell) — adaptado pra rodar como função integrada ao
        menu/GUI deste script. Estratégia multi-pass:
          1) Agrupa por TAMANHO (rápido, só metadado).
          2) Calcula HASH (SHA256) só dentro dos grupos com 2+ arquivos do
             mesmo tamanho — evita hashear a coleção inteira.
          3) Agrupa por hash -> cada grupo com 2+ é uma duplicata REAL
             (conteúdo idêntico, não é heurística de nome).
        Em cada grupo, mantém 1 cópia (estratégia -Manter: mais antiga, mais
        nova, ou maior tamanho) e MOVE as demais para revisão por padrão
        (reversível) — ou DELETA de verdade com -Deletar. Antes de mover/
        deletar, faz um BACKUP automático das duplicatas (a menos que
        -SemBackup) — rede de segurança extra além do próprio -WhatIf/-Confirm.
        Gera relatório em CSV (plano de duplicatas) e um resumo em TXT.

        Diferente do script original (que gravava _RELATORIOS/_DUPLICADOS/
        _BACKUP DENTRO da pasta escaneada): aqui tudo fica centralizado em
        C:\ScriptsLogs\Duplicatas_<data>\, pra não espalhar pastas novas
        dentro de Documentos/Imagens/etc. de quem está sendo atendido — mais
        adequado a rodar numa máquina de terceiros.

        Protege nomes de sistema (desktop.ini, Thumbs.db, .gitkeep...) e
        ignora arquivos abaixo de -TamanhoMinimoKB (0 byte já é coberto por
        Clear-EmptyFilesAndFolders). Suporta -WhatIf/-Confirm; ConfirmImpact=
        High pede confirmação por padrão (mesmo padrão de Restore-SystemDefaults).
    .PARAMETER Path
        Pastas-raiz onde procurar (recursivo, inclui subpastas; aceita várias).
        Padrão: Downloads, Documentos, Área de Trabalho, Imagens, Vídeos e
        Música do usuário atual (as que existirem).
    .PARAMETER Manter
        Qual cópia manter em cada grupo: 'MaisAntigo' (padrão, por
        CreationTime), 'MaisNovo', ou 'Maior' (mantém o arquivo de maior
        tamanho — útil quando "duplicatas" na verdade têm qualidade/resolução
        diferente, ex.: fotos reexportadas).
    .PARAMETER TiposArquivo
        Filtro de extensões (ex.: '*.jpg','*.pdf'). Padrão: todos ('*').
    .PARAMETER IncluirComuns
        Atalho: filtra só pelos tipos mais comuns de duplicar (imagens,
        vídeos, documentos, compactados) — substitui -TiposArquivo se usado junto.
    .PARAMETER TamanhoMinimoKB
        Ignora arquivos menores que isso (padrão 1 KB).
    .PARAMETER Deletar
        Sem isso (padrão), as duplicatas são MOVIDAS para revisão em
        C:\ScriptsLogs\Duplicatas_<data>\_DUPLICADOS (reversível — dá pra
        conferir e apagar depois). Com isso, são DELETADAS de verdade (ainda
        com backup automático, a menos que -SemBackup).
    .PARAMETER SemBackup
        Desativa o backup automático das duplicatas antes de mover/deletar.
        Por padrão o backup fica ligado — é a rede de segurança extra deste
        comando, além do -WhatIf/-Confirm.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [string[]]$Path = @(
            (Join-Path $env:USERPROFILE 'Downloads'),
            [Environment]::GetFolderPath('MyDocuments'),
            (Join-Path $env:USERPROFILE 'Desktop'),
            [Environment]::GetFolderPath('MyPictures'),
            [Environment]::GetFolderPath('MyVideos'),
            [Environment]::GetFolderPath('MyMusic')
        ),
        [ValidateSet('MaisAntigo', 'MaisNovo', 'Maior')]
        [string]$Manter = 'MaisAntigo',
        [string[]]$TiposArquivo = @('*'),
        [switch]$IncluirComuns,
        [int]$TamanhoMinimoKB = 1,
        [switch]$Deletar,
        [switch]$SemBackup
    )

    # --- Helpers locais (escopo só desta função, evita colidir com o resto do script) ---
    function Get-HumanReadableSize {
        param([long]$Size)
        if ($Size -lt 1KB) { return "$Size B" }
        if ($Size -lt 1MB) { return "{0:N2} KB" -f ($Size / 1KB) }
        if ($Size -lt 1GB) { return "{0:N2} MB" -f ($Size / 1MB) }
        return "{0:N2} GB" -f ($Size / 1GB)
    }
    function Get-SafeDestination {
        param([string]$TargetDir, [string]$FileName)
        $dest = Join-Path $TargetDir $FileName
        $i = 1
        $base = [System.IO.Path]::GetFileNameWithoutExtension($FileName)
        $ext = [System.IO.Path]::GetExtension($FileName)
        while (Test-Path -LiteralPath $dest) {
            $dest = Join-Path $TargetDir ("{0}__dup{1}{2}" -f $base, $i, $ext)
            $i++
        }
        return $dest
    }
    function Test-FileAccess {
        param([string]$Path)
        try { [void][System.IO.File]::OpenRead($Path).Close(); return $true }
        catch { return $false }
    }

    if ($IncluirComuns) {
        $TiposArquivo = @(
            '*.jpg', '*.jpeg', '*.png', '*.gif', '*.bmp', '*.webp', '*.heic',
            '*.mp4', '*.mkv', '*.avi', '*.mov', '*.flv', '*.wmv', '*.3gp',
            '*.pdf', '*.docx', '*.xlsx', '*.pptx', '*.txt', '*.zip', '*.rar'
        )
    }

    $protectedNames = @('desktop.ini', 'thumbs.db', '.gitkeep', '.keep', '.placeholder', 'ntuser.dat', 'iconcache.db')
    $activity = "Busca de Arquivos Duplicados"
    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    $relatoriosDir = Join-Path (Get-SupremoPastaLogs) "Duplicatas_$ts"

    $pastasValidas = @($Path | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
    if ($pastasValidas.Count -eq 0) {
        Write-Log "Nenhuma das pastas informadas existe. Nada a fazer." -Type Warning
        return
    }
    Write-Log "Iniciando busca por arquivos duplicados em: $($pastasValidas -join '; ')" -Type Info

    try {
        # --- FASE 1: coletar arquivos elegíveis (1 passada por pasta, filtra tudo junto) ---
        Grant-WriteProgress -Activity $activity -Status "Enumerando arquivos..." -PercentComplete 5
        $minBytes = $TamanhoMinimoKB * 1KB
        $filtraPorTipo = ($TiposArquivo -notcontains '*')
        $itens = New-Object System.Collections.Generic.List[System.IO.FileInfo]
        foreach ($raiz in $pastasValidas) {
            Get-ChildItem -LiteralPath $raiz -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
                $f = $_
                if ($f.Length -lt $minBytes) { return }
                if ($f.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { return }
                if ($protectedNames -contains $f.Name.ToLower()) { return }
                if ($f.FullName -match '\\ScriptsLogs\\') { return }  # nunca reprocessa os proprios relatorios/backups
                if ($filtraPorTipo) {
                    $bate = $false
                    foreach ($padrao in $TiposArquivo) { if ($f.Name -like $padrao) { $bate = $true; break } }
                    if (-not $bate) { return }
                }
                $itens.Add($f)
            }
        }
        $totalItens = $itens.Count
        Write-Log "Arquivos elegíveis analisados: $totalItens" -Type Info
        if ($totalItens -lt 2) {
            Write-Log "Menos de 2 arquivos elegíveis — nada a comparar." -Type Info
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
            return
        }

        # --- FASE 2: agrupar por tamanho (rapido, so metadado) ---
        Grant-WriteProgress -Activity $activity -Status "Agrupando por tamanho..." -PercentComplete 15
        $porTamanho = @($itens | Group-Object Length | Where-Object { $_.Count -gt 1 })
        Write-Log "Grupos com múltiplos arquivos do mesmo tamanho: $($porTamanho.Count) (candidatos a hash)" -Type Info

        # --- FASE 3: hash SO nos grupos candidatos ---
        $comHash = @()
        $errosAcesso = 0
        $totalGrupos = [math]::Max(1, $porTamanho.Count)
        $i = 0
        foreach ($grupoTamanho in $porTamanho) {
            $i++
            if (($i % 15) -eq 0 -or $i -eq $porTamanho.Count) {
                $pct = 15 + [math]::Min(50, [math]::Round(($i / $totalGrupos) * 50))
                Grant-WriteProgress -Activity $activity -Status "Calculando hash ($i/$($porTamanho.Count) grupos)..." -PercentComplete $pct
            }
            foreach ($f in $grupoTamanho.Group) {
                if (-not (Test-FileAccess $f.FullName)) {
                    Write-Log "AVISO: sem acesso a '$($f.FullName)' — ignorado." -Type Warning
                    $errosAcesso++
                    continue
                }
                try {
                    $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
                    $comHash += [pscustomobject]@{ Arquivo = $f; Hash = $hash }
                } catch {
                    Write-Log "AVISO: falha ao calcular hash de '$($f.FullName)': $($_.Exception.Message)" -Type Warning
                    $errosAcesso++
                }
            }
        }
        if ($errosAcesso -gt 0) { Write-Log "$errosAcesso arquivo(s) ignorado(s) por erro de acesso/hash." -Type Warning }

        # --- FASE 4: agrupar por hash -> duplicatas REAIS ---
        Grant-WriteProgress -Activity $activity -Status "Identificando duplicatas..." -PercentComplete 70
        $gruposDup = @($comHash | Group-Object Hash | Where-Object { $_.Count -gt 1 })
        $totalDupArquivos = 0
        foreach ($g in $gruposDup) { $totalDupArquivos += ($g.Count - 1) }

        Write-Log "Grupos de duplicatas: $($gruposDup.Count) | arquivos duplicados a processar: $totalDupArquivos" -Type Info
        if ($gruposDup.Count -eq 0) {
            Write-Log "Nenhuma duplicata encontrada." -Type Success
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
            return
        }

        # --- FASE 5: estrategia de retencao -> monta o plano de mover/deletar ---
        Grant-WriteProgress -Activity $activity -Status "Aplicando estratégia de retenção ($Manter)..." -PercentComplete 78
        $plano = @()
        $espacoBytes = 0
        foreach ($g in $gruposDup) {
            $ordenado = @(switch ($Manter) {
                'MaisAntigo' { $g.Group.Arquivo | Sort-Object CreationTime }
                'MaisNovo'   { $g.Group.Arquivo | Sort-Object CreationTime -Descending }
                'Maior'      { $g.Group.Arquivo | Sort-Object @{Expression = 'Length'; Descending = $true}, CreationTime }
            })
            $manterArq = $ordenado[0]
            $moverArq = @($ordenado[1..($ordenado.Count - 1)])
            foreach ($x in $moverArq) {
                $plano += [pscustomobject]@{
                    Hash      = $g.Name
                    Manter    = $manterArq
                    Duplicata = $x
                    DestPasta = Join-Path (Join-Path $relatoriosDir '_DUPLICADOS') $g.Name
                }
                $espacoBytes += $x.Length
            }
        }
        $espacoMB = [math]::Round($espacoBytes / 1MB, 1)

        # --- FASE 6: relatorio (sempre gerado no log, mesmo em -WhatIf/Simular) ---
        $acaoTxt = if ($Deletar) { 'deletar' } else { 'mover para revisão' }
        Write-Log "=== Relatório de duplicatas ===" -Type Info
        Write-Log "Estratégia de retenção: $Manter | ação: $acaoTxt | arquivos: $totalDupArquivos | espaço a liberar: $espacoMB MB" -Type Info
        foreach ($p in $plano) {
            Write-Log "[$(if($Deletar){'DELETAR'}else{'MOVER'})] mantém: $($p.Manter.FullName)" -Type Debug
            Write-Log ("           {0}: {1} ({2})" -f $(if($Deletar){'deleta'}else{'move'}), $p.Duplicata.FullName, (Get-HumanReadableSize $p.Duplicata.Length)) -Type Debug
        }

        # --- FASE 7: confirmar (ShouldProcess) e executar ---
        $descAlvo = if ($Deletar) { "deletar" } else { "mover para revisão em $relatoriosDir\_DUPLICADOS" }
        if ($PSCmdlet.ShouldProcess("$totalDupArquivos arquivo(s) duplicado(s) ($espacoMB MB)", $descAlvo)) {
            New-Item -ItemType Directory -Path $relatoriosDir -Force -ErrorAction SilentlyContinue | Out-Null

            # backup automatico ANTES de mover/deletar -- rede de seguranca extra
            if (-not $SemBackup -and -not (Test-ModoSimulacao)) {
                $backupDir = Join-Path $relatoriosDir '_BACKUP'
                New-Item -ItemType Directory -Path $backupDir -Force -ErrorAction SilentlyContinue | Out-Null
                Write-Log "Criando backup de segurança em '$backupDir'..." -Type Info
                $i = 0
                foreach ($p in $plano) {
                    $i++
                    Grant-WriteProgress -Activity $activity -Status "Backup ($i/$($plano.Count))..." -PercentComplete (80 + [math]::Min(10, [math]::Round(($i / $plano.Count) * 10)))
                    try {
                        $destBkp = Get-SafeDestination -TargetDir $backupDir -FileName $p.Duplicata.Name
                        Copy-Item -LiteralPath $p.Duplicata.FullName -Destination $destBkp -Force -ErrorAction Stop
                    } catch {
                        Write-Log "AVISO: falha ao fazer backup de '$($p.Duplicata.FullName)': $($_.Exception.Message)" -Type Warning
                    }
                }
                Write-Log "Backup concluído." -Type Success
            }

            # executa: move (padrao) ou deleta (-Deletar)
            $processados = 0
            $falhas = 0
            foreach ($p in $plano) {
                try {
                    if (-not (Test-ModoSimulacao)) {
                        if ($Deletar) {
                            Remove-Item -LiteralPath $p.Duplicata.FullName -Force -ErrorAction Stop
                        } else {
                            New-Item -ItemType Directory -Path $p.DestPasta -Force -ErrorAction SilentlyContinue | Out-Null
                            $dest = Get-SafeDestination -TargetDir $p.DestPasta -FileName $p.Duplicata.Name
                            Move-Item -LiteralPath $p.Duplicata.FullName -Destination $dest -Force -ErrorAction Stop
                        }
                        $processados++
                    } else {
                        Write-Log "Modo WhatIf: '$($p.Duplicata.FullName)' seria $(if($Deletar){'deletado'}else{'movido'})." -Type Debug
                    }
                } catch {
                    $falhas++
                    Write-Log "AVISO: falha ao processar '$($p.Duplicata.FullName)': $($_.Exception.Message)" -Type Warning
                }
            }

            # relatorio CSV + resumo TXT (so quando executou de verdade)
            if (-not (Test-ModoSimulacao)) {
                try {
                    $plano | Select-Object Hash, @{N = 'Manter'; E = { $_.Manter.FullName } }, @{N = 'Duplicata'; E = { $_.Duplicata.FullName } }, @{N = 'TamanhoBytes'; E = { $_.Duplicata.Length } } |
                        Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath (Join-Path $relatoriosDir "duplicados_$ts.csv")
                    $resumo = @(
                        "Data/Hora: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
                        "Pastas analisadas: $($pastasValidas -join '; ')"
                        "Arquivos analisados: $totalItens"
                        "Grupos de duplicatas: $($gruposDup.Count)"
                        "Arquivos duplicados: $totalDupArquivos"
                        "Estratégia de retenção: $Manter"
                        "Ação: $(if ($Deletar) { 'DELETADOS' } else { 'MOVIDOS para revisão' })"
                        "Processados com sucesso: $processados"
                        "Falhas: $falhas"
                        "Espaço liberado: $(Get-HumanReadableSize $espacoBytes)"
                        "Backup: $(if ($SemBackup) { 'desativado (-SemBackup)' } else { "$relatoriosDir\_BACKUP" })"
                    )
                    $resumo -join "`r`n" | Out-File -Encoding UTF8 -LiteralPath (Join-Path $relatoriosDir "resumo_$ts.txt")
                    Write-Log "Relatórios salvos em: $relatoriosDir" -Type Info
                } catch {
                    Write-Log "AVISO: falha ao salvar relatórios: $($_.Exception.Message)" -Type Warning
                }
                Write-Log "Concluído: $processados processado(s), $falhas falha(s), $(Get-HumanReadableSize $espacoBytes) $(if ($Deletar) { 'liberados' } else { 'movidos para revisão' })." -Type Success
            }
        }
    } catch {
        Write-Log "ERRO GERAL na busca de duplicatas: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
        Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
    } finally {
        Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
    }
}

function Convert-IvmsCctvVideos {
    <#
    .SYNOPSIS
        Converte vídeos exportados do iVMS-4200 (H.265/HEVC com aspect ratio
        errado) para um MP4 compatível, via ffmpeg.
    .DESCRIPTION
        Reaplica, arquivo por arquivo, o comando ffmpeg validado manualmente
        pelo Regnon: remuxa o vídeo (-c:v copy, sem recodificar) corrigindo o
        SAR (sample aspect ratio) via bitstream filter hevc_metadata, marca o
        codec como hvc1 no container (compatibilidade com QuickTime/iOS/
        macOS), recodifica o áudio para AAC 64kbps/16kHz e ativa faststart
        (MOOV atom no início do arquivo). Como o vídeo não é recodificado, é
        rápido e sem perda de qualidade — só remux + correção de metadado.

        Cada arquivo de -SourceFiles é salvo em -DestFolder com o MESMO nome
        do arquivo de origem. Se já existir um arquivo com esse nome no
        destino, por padrão gera um nome alternativo (não sobrescreve) — use
        -SobrescreverExistente para forçar a sobrescrita.

        Requer ffmpeg no PATH do sistema (ex.: winget install ffmpeg ou
        winget install Gyan.FFmpeg). Suporta -WhatIf/-Confirm.
    .PARAMETER SourceFiles
        Caminho(s) completo(s) do(s) arquivo(s) de vídeo de origem (ex.: os
        .mp4 exportados de dentro das pastas de gravação do iVMS-4200).
    .PARAMETER DestFolder
        Pasta de destino onde os vídeos convertidos serão salvos (criada se
        não existir).
    .PARAMETER SobrescreverExistente
        Se já existir um arquivo com o mesmo nome em -DestFolder, sobrescreve
        em vez de gerar um nome alternativo (padrão: não sobrescreve).
    .EXAMPLE
        Convert-IvmsCctvVideos -SourceFiles 'C:\...\DIREÇÃO_..._4012182.mp4' -DestFolder 'C:\Videos\Convertidos'
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$SourceFiles,

        [Parameter(Mandatory = $true)]
        [string]$DestFolder,

        [switch]$SobrescreverExistente
    )

    # --- Helper local (escopo só desta função) ---
    function Get-SafeVideoDestination {
        param([string]$TargetDir, [string]$FileName)
        $dest = Join-Path $TargetDir $FileName
        $i = 1
        $base = [System.IO.Path]::GetFileNameWithoutExtension($FileName)
        $ext = [System.IO.Path]::GetExtension($FileName)
        while (Test-Path -LiteralPath $dest) {
            $dest = Join-Path $TargetDir ("{0}_conv{1}{2}" -f $base, $i, $ext)
            $i++
        }
        return $dest
    }

    # Lê o codec de vídeo do arquivo (ffprobe; se não houver, o texto do ffmpeg -i). Devolve $null se não
    # conseguir ler: nesse caso o comportamento antigo (tentar converter) é mantido.
    function Get-VideoCodecName {
        param([string]$Path)
        try {
            if (Test-CommandExists 'ffprobe') {
                $c = (& ffprobe -v error -select_streams v:0 -show_entries stream=codec_name -of 'default=nw=1:nk=1' $Path 2>$null | Select-Object -First 1)
                if ($c) { return ([string]$c).Trim().ToLowerInvariant() }
            }
            $info = (& ffmpeg -hide_banner -i $Path 2>&1 | Out-String)
            if ($info -match 'Video:\s*([A-Za-z0-9_]+)') { return $Matches[1].ToLowerInvariant() }
        } catch { }
        return $null
    }

    $activity = "Conversão de Vídeos iVMS-4200"

    if (-not (Test-CommandExists 'ffmpeg')) {
        Write-Log "ffmpeg não encontrado no PATH. Instale com 'winget install ffmpeg' (ou Gyan.FFmpeg) e tente novamente." -Type Error
        return
    }

    $arquivosValidos = @($SourceFiles | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -Unique)
    $invalidos = @($SourceFiles | Where-Object { $_ -and -not (Test-Path -LiteralPath $_ -PathType Leaf) })
    foreach ($inv in $invalidos) { Write-Log "AVISO: arquivo de origem não encontrado, ignorado: $inv" -Type Warning }
    if ($arquivosValidos.Count -eq 0) {
        Write-Log "Nenhum arquivo de origem válido informado. Nada a fazer." -Type Warning
        return
    }

    Write-Log "Iniciando conversão de $($arquivosValidos.Count) vídeo(s) para '$DestFolder'..." -Type Info

    try {
        if (-not (Test-Path -LiteralPath $DestFolder)) {
            if ($PSCmdlet.ShouldProcess($DestFolder, "criar pasta de destino")) {
                if (-not (Test-ModoSimulacao)) { New-Item -ItemType Directory -Path $DestFolder -Force -ErrorAction Stop | Out-Null }
            }
        }

        $total = $arquivosValidos.Count
        $processados = 0
        $falhas = 0
        $ignorados = 0
        $i = 0
        foreach ($origem in $arquivosValidos) {
            $i++
            $nomeArquivo = Split-Path -Leaf $origem
            Grant-WriteProgress -Activity $activity -Status "Convertendo ($i/$total): $nomeArquivo" -PercentComplete ([math]::Round(($i / $total) * 100))

            # O remux abaixo (hevc_metadata + tag hvc1) só vale para H.265/HEVC. Arquivo em outro codec
            # (ex.: H.264, como os .mp4 do WhatsApp) não precisa de conversão e faria o ffmpeg falhar.
            $codec = Get-VideoCodecName -Path $origem
            if ($codec -and $codec -ne 'hevc') {
                $ignorados++
                Write-Log "Ignorado (o vídeo já é '$codec', não HEVC; nada a converter): '$nomeArquivo'" -Type Warning
                continue
            }

            $destino = if ($SobrescreverExistente) { Join-Path $DestFolder $nomeArquivo } else { Get-SafeVideoDestination -TargetDir $DestFolder -FileName $nomeArquivo }
            # O ffmpeg não edita arquivo no lugar: se o destino for o próprio arquivo de origem (mesma pasta
            # com "sobrescrever"), grava com nome alternativo em vez de falhar ("same as Input").
            if ([string]::Equals([System.IO.Path]::GetFullPath($destino), [System.IO.Path]::GetFullPath($origem), [System.StringComparison]::OrdinalIgnoreCase)) {
                $destino = Get-SafeVideoDestination -TargetDir $DestFolder -FileName $nomeArquivo
                Write-Log "AVISO: o destino seria o próprio arquivo de origem; usando '$([System.IO.Path]::GetFileName($destino))'." -Type Warning
            }

            if ($PSCmdlet.ShouldProcess($origem, "converter para '$destino'")) {
                if (-not (Test-ModoSimulacao)) {
                    # Na GUI o andamento vem do tail do arquivo de log (Write-Progress não aparece lá):
                    # sem esta linha antes do ffmpeg a tela fica muda durante cada conversão.
                    Write-Log "Convertendo ($i/$total): '$nomeArquivo'..." -Type Info
                    # Comando base validado manualmente pelo Regnon: remux + correção de
                    # SAR (hevc_metadata) + tag hvc1 + audio AAC 64k/16kHz + faststart.
                    $ffmpegArgs = @(
                        '-y', '-i', $origem,
                        '-map', '0:v:0', '-map', '0:a:0?',
                        '-c:v', 'copy',
                        '-bsf:v', 'hevc_metadata=sample_aspect_ratio=2/1',
                        '-tag:v', 'hvc1',
                        '-c:a', 'aac', '-b:a', '64k', '-ar', '16000',
                        '-avoid_negative_ts', 'make_zero',
                        '-movflags', '+faststart',
                        $destino
                    )
                    try {
                        $saida = & ffmpeg @ffmpegArgs 2>&1
                        if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $destino)) {
                            $processados++
                            Write-Log "Convertido: '$origem' -> '$destino'" -Type Success
                        } else {
                            $falhas++
                            Write-Log "ERRO: ffmpeg terminou com código $LASTEXITCODE ao converter '$origem'." -Type Error
                            $saida | Select-Object -Last 20 | ForEach-Object { Write-Log "  ffmpeg: $_" -Type Debug }
                        }
                    } catch {
                        $falhas++
                        Write-Log "ERRO ao converter '$origem': $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
                    }
                } else {
                    Write-Log "Modo WhatIf: '$origem' seria convertido para '$destino'." -Type Debug
                }
            }
        }

        Write-Log "Conversão concluída: $processados vídeo(s) convertido(s), $ignorados ignorado(s) (não eram HEVC), $falhas falha(s)." -Type $(if ($falhas -eq 0) { 'Success' } else { 'Warning' })
    } catch {
        Write-Log "ERRO GERAL na conversão de vídeos: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
        Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
    } finally {
        Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
    }
}

function Compress-Videos {
    <#
    .SYNOPSIS
        Comprime vídeos (qualquer formato que o ffmpeg leia) para MP4 H.264 menor,
        pra enviar por WhatsApp/e-mail ou liberar espaço.
    .DESCRIPTION
        Recodifica cada arquivo de -SourceFiles com ffmpeg (libx264 + áudio AAC,
        faststart) e salva como "<nome>_comprimido.mp4". O ORIGINAL NUNCA é
        alterado nem apagado. Dois modos:

        - Por perfil (padrão): -Perfil Leve (qualidade alta, até 1080p), Medio
          (equilíbrio, até 720p, padrão) ou Forte (bem menor, até 480p). Nunca
          aumenta a resolução; só reduz se o vídeo for maior que o teto do perfil.
        - Por tamanho-alvo: -TamanhoAlvoMB 15 calcula o bitrate pela duração do
          vídeo pra ficar em até ~15 MB (com 8% de margem) e escolhe a altura pela
          taxa resultante. Quando informado, vale no lugar do perfil. Alvo
          pequeno demais pra duração (menos de ~100 kbps de vídeo) é recusado.

        Se o resultado não ficar menor que o original, o arquivo novo é descartado
        e o original é mantido (aviso no log). Se já existir "<nome>_comprimido.mp4"
        no destino, gera nome alternativo (-SobrescreverExistente força a troca).
        Requer ffmpeg no PATH (winget install Gyan.FFmpeg); ffprobe, se houver,
        agiliza a leitura da duração. Suporta -WhatIf/-Confirm.
    .PARAMETER SourceFiles
        Caminho(s) completo(s) do(s) vídeo(s) de origem.
    .PARAMETER DestFolder
        Pasta de destino (criada se não existir). Se omitida, usa a pasta do
        próprio arquivo de origem.
    .PARAMETER Perfil
        Leve, Medio (padrão) ou Forte. Ignorado se -TamanhoAlvoMB for informado.
    .PARAMETER TamanhoAlvoMB
        Tamanho máximo desejado por arquivo, em MB (0 = desligado, usa o perfil).
    .PARAMETER SobrescreverExistente
        Se já existir o arquivo "_comprimido" no destino, sobrescreve em vez de
        gerar nome alternativo.
    .EXAMPLE
        Compress-Videos -SourceFiles 'C:\Videos\aula.mp4' -Perfil Medio
    .EXAMPLE
        Compress-Videos -SourceFiles 'C:\Videos\aula.mp4' -TamanhoAlvoMB 15 -DestFolder 'C:\Videos\Menores'
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$SourceFiles,

        [string]$DestFolder,

        [ValidateSet('Leve', 'Medio', 'Forte')]
        [string]$Perfil = 'Medio',

        [int]$TamanhoAlvoMB = 0,

        [switch]$SobrescreverExistente
    )

    # --- Helpers locais (escopo só desta função) ---
    function Get-SafeCompressedDestination {
        param([string]$TargetDir, [string]$BaseName)
        $dest = Join-Path $TargetDir ("{0}_comprimido.mp4" -f $BaseName)
        $n = 2
        while (Test-Path -LiteralPath $dest) {
            $dest = Join-Path $TargetDir ("{0}_comprimido{1}.mp4" -f $BaseName, $n)
            $n++
        }
        return $dest
    }

    # Duração em segundos (ffprobe; se não houver, texto do ffmpeg -i). $null se não conseguir ler.
    function Get-VideoDurationSeconds {
        param([string]$Path)
        try {
            if (Test-CommandExists 'ffprobe') {
                $d = (& ffprobe -v error -show_entries format=duration -of 'default=nw=1:nk=1' $Path 2>$null | Select-Object -First 1)
                $v = 0.0
                if ($d -and [double]::TryParse(([string]$d).Trim(), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$v) -and $v -gt 0) { return $v }
            }
            $info = (& ffmpeg -hide_banner -i $Path 2>&1 | Out-String)
            if ($info -match 'Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)') {
                return ([int]$Matches[1] * 3600) + ([int]$Matches[2] * 60) + [double]::Parse($Matches[3], [System.Globalization.CultureInfo]::InvariantCulture)
            }
        } catch { }
        return $null
    }

    function Format-VideoSize {
        param([double]$Bytes)
        if ($Bytes -ge 1GB) { return ('{0:N2} GB' -f ($Bytes / 1GB)) }
        return ('{0:N1} MB' -f ($Bytes / 1MB))
    }

    $activity = "Compressão de Vídeos"

    if (-not (Test-CommandExists 'ffmpeg')) {
        Write-Log "ffmpeg não encontrado no PATH. Instale com 'winget install Gyan.FFmpeg' e tente novamente." -Type Error
        return
    }

    $arquivosValidos = @($SourceFiles | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -Unique)
    $invalidos = @($SourceFiles | Where-Object { $_ -and -not (Test-Path -LiteralPath $_ -PathType Leaf) })
    foreach ($inv in $invalidos) { Write-Log "AVISO: arquivo de origem não encontrado, ignorado: $inv" -Type Warning }
    if ($arquivosValidos.Count -eq 0) {
        Write-Log "Nenhum arquivo de origem válido informado. Nada a fazer." -Type Warning
        return
    }
    if ($TamanhoAlvoMB -lt 0) {
        Write-Log "TamanhoAlvoMB não pode ser negativo (use 0 para desligar)." -Type Error
        return
    }

    # Perfis: CRF do x264 (menor = melhor qualidade), altura máxima e bitrate do áudio.
    $perfis = @{
        'Leve'  = @{ Crf = 23; Altura = 1080; AudioK = 128 }
        'Medio' = @{ Crf = 27; Altura = 720;  AudioK = 96 }
        'Forte' = @{ Crf = 31; Altura = 480;  AudioK = 64 }
    }
    $modo = if ($TamanhoAlvoMB -gt 0) { "tamanho-alvo de $TamanhoAlvoMB MB" } else { "perfil $Perfil" }
    Write-Log "Iniciando compressão de $($arquivosValidos.Count) vídeo(s) ($modo)..." -Type Info

    try {
        $total = $arquivosValidos.Count
        $processados = 0
        $ignorados = 0
        $falhas = 0
        $bytesAntes = 0.0
        $bytesDepois = 0.0
        $i = 0
        foreach ($origem in $arquivosValidos) {
            $i++
            $nomeArquivo = Split-Path -Leaf $origem
            $baseNome = [System.IO.Path]::GetFileNameWithoutExtension($nomeArquivo)
            Grant-WriteProgress -Activity $activity -Status "Comprimindo ($i/$total): $nomeArquivo" -PercentComplete ([math]::Round(($i / $total) * 100))

            $pastaDestino = if ($DestFolder) { $DestFolder } else { Split-Path -Parent $origem }
            $tamOrigem = (Get-Item -LiteralPath $origem).Length

            # --- Parâmetros de vídeo/áudio deste arquivo ---
            $audioK = 96
            $dur = $null
            if ($TamanhoAlvoMB -gt 0) {
                $dur = Get-VideoDurationSeconds -Path $origem
                if (-not $dur) {
                    $falhas++
                    Write-Log "ERRO: não consegui ler a duração de '$nomeArquivo' (necessária para o tamanho-alvo). Use -Perfil." -Type Error
                    continue
                }
                # 1 MB = 8388 kbit; 8% de margem pro container e variações do codificador.
                $videoK = [int][math]::Floor(($TamanhoAlvoMB * 8388 * 0.92) / $dur - $audioK)
                if ($videoK -lt 100) {
                    $falhas++
                    Write-Log "ERRO: $TamanhoAlvoMB MB é pequeno demais para '$nomeArquivo' ($([math]::Round($dur / 60, 1)) min). Aumente o alvo ou use -Perfil Forte." -Type Error
                    continue
                }
                $altura = if ($videoK -ge 2500) { 1080 } elseif ($videoK -ge 1000) { 720 } elseif ($videoK -ge 400) { 480 } else { 360 }
                $qualidade = @('-b:v', "${videoK}k", '-maxrate', "$([int]($videoK * 1.5))k", '-bufsize', "$($videoK * 3)k")
            } else {
                $p = $perfis[$Perfil]
                $audioK = $p.AudioK
                $altura = $p.Altura
                $qualidade = @('-crf', [string]$p.Crf)
            }

            $destino = if ($SobrescreverExistente) { Join-Path $pastaDestino ("{0}_comprimido.mp4" -f $baseNome) } else { Get-SafeCompressedDestination -TargetDir $pastaDestino -BaseName $baseNome }
            # O ffmpeg não edita arquivo no lugar: se o destino fosse o próprio original, usa nome alternativo.
            if ([string]::Equals([System.IO.Path]::GetFullPath($destino), [System.IO.Path]::GetFullPath($origem), [System.StringComparison]::OrdinalIgnoreCase)) {
                $destino = Get-SafeCompressedDestination -TargetDir $pastaDestino -BaseName $baseNome
            }

            if ($PSCmdlet.ShouldProcess($origem, "comprimir para '$destino'")) {
                if (-not (Test-ModoSimulacao)) {
                    if (-not (Test-Path -LiteralPath $pastaDestino)) {
                        New-Item -ItemType Directory -Path $pastaDestino -Force -ErrorAction Stop | Out-Null
                    }
                    Write-Log "Comprimindo ($i/$total): '$nomeArquivo' ($(Format-VideoSize $tamOrigem))..." -Type Info
                    $ffmpegArgs = @(
                        '-nostdin', '-y', '-hide_banner', '-loglevel', 'error',
                        '-progress', 'pipe:1', '-nostats',
                        '-i', $origem,
                        '-map', '0:v:0', '-map', '0:a:0?',
                        '-c:v', 'libx264', '-preset', 'medium'
                    ) + $qualidade + @(
                        '-vf', "scale=-2:min($altura\,ih)",
                        '-pix_fmt', 'yuv420p',
                        '-c:a', 'aac', '-b:a', "${audioK}k",
                        '-movflags', '+faststart',
                        $destino
                    )
                    try {
                        # Progresso: o ffmpeg informa o tempo já processado (-progress pipe:1); dividido pela
                        # duração dá o percentual, que vai para a barra (Write-Progress) e para o log a cada 10%.
                        $durProg = if ($dur) { $dur } else { Get-VideoDurationSeconds -Path $origem }
                        $relogio = [System.Diagnostics.Stopwatch]::StartNew()
                        $ultimoPct = -1
                        $ultimoLog = -10
                        $saida = New-Object System.Collections.Generic.List[string]
                        & ffmpeg @ffmpegArgs 2>&1 | ForEach-Object {
                            $linha = [string]$_
                            if ($linha -match '^out_time_(?:us|ms)=(\d+)$') {
                                if ($durProg -and $durProg -gt 0) {
                                    $frac = [math]::Min(1.0, ([double]$Matches[1] / 1000000.0) / $durProg)
                                    $pct = [int][math]::Floor($frac * 100)
                                    if ($pct -ne $ultimoPct) {
                                        $ultimoPct = $pct
                                        $geral = [int][math]::Floor((($i - 1) + $frac) / $total * 100)
                                        Grant-WriteProgress -Activity $activity -Status "Comprimindo ($i/$total): $nomeArquivo - $pct%" -PercentComplete ([math]::Min(99, $geral))
                                        if ($pct -ge ($ultimoLog + 10)) {
                                            $ultimoLog = $pct - ($pct % 10)
                                            $eta = if ($frac -gt 0.02) { ' (faltam ~' + [TimeSpan]::FromSeconds([math]::Round($relogio.Elapsed.TotalSeconds * (1 - $frac) / $frac)).ToString('mm\:ss') + ')' } else { '' }
                                            Write-Log "  $nomeArquivo : $pct%$eta" -Type Info
                                        }
                                    }
                                }
                            } elseif ($linha -notmatch '^(frame|fps|stream_[0-9_]+_q|bitrate|total_size|out_time\w*|dup_frames|drop_frames|speed|progress)=') {
                                $saida.Add($linha)
                            }
                        }
                        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $destino)) {
                            $falhas++
                            Write-Log "ERRO: ffmpeg terminou com código $LASTEXITCODE ao comprimir '$origem'." -Type Error
                            $saida | Select-Object -Last 15 | ForEach-Object { Write-Log "  ffmpeg: $_" -Type Debug }
                            if (Test-Path -LiteralPath $destino) { Remove-Item -LiteralPath $destino -Force -ErrorAction SilentlyContinue }
                        } else {
                            $tamNovo = (Get-Item -LiteralPath $destino).Length
                            if ($tamNovo -ge $tamOrigem) {
                                # Não compensou: descarta o novo e mantém o original (nada foi alterado).
                                Remove-Item -LiteralPath $destino -Force -ErrorAction SilentlyContinue
                                $ignorados++
                                Write-Log "Ignorado: '$nomeArquivo' já é bem compacto; o resultado ficaria com $(Format-VideoSize $tamNovo) (original $(Format-VideoSize $tamOrigem)). Original mantido." -Type Warning
                            } else {
                                $processados++
                                $bytesAntes += $tamOrigem
                                $bytesDepois += $tamNovo
                                $economia = [math]::Round((1 - ($tamNovo / $tamOrigem)) * 100)
                                Write-Log "Comprimido: '$nomeArquivo' $(Format-VideoSize $tamOrigem) -> $(Format-VideoSize $tamNovo) (-$economia%) em '$destino'" -Type Success
                                if ($TamanhoAlvoMB -gt 0 -and $tamNovo -gt ($TamanhoAlvoMB * 1MB)) {
                                    Write-Log "AVISO: ficou acima do alvo de $TamanhoAlvoMB MB (vídeos com muito movimento oscilam). Rode de novo com um alvo menor." -Type Warning
                                }
                            }
                        }
                    } catch {
                        $falhas++
                        Write-Log "ERRO ao comprimir '$origem': $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
                    }
                } else {
                    Write-Log "Modo WhatIf: '$origem' seria comprimido para '$destino' ($modo)." -Type Debug
                }
            }
        }

        $resumo = "Compressão concluída: $processados comprimido(s), $ignorados ignorado(s), $falhas falha(s)."
        if ($processados -gt 0) { $resumo += " Total: $(Format-VideoSize $bytesAntes) -> $(Format-VideoSize $bytesDepois)." }
        Write-Log $resumo -Type $(if ($falhas -eq 0) { 'Success' } else { 'Warning' })
    } catch {
        Write-Log "ERRO GERAL na compressão de vídeos: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
        Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
    } finally {
        Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
    }
}

function Invoke-CamFix {
    <#
    .SYNOPSIS
        Organiza fotos/vídeos/arquivos de uma pasta: renomeia por data EXIF
        (rename), limpa espaços duplicados no nome (clean), remove pastas
        vazias (emptyfolders) ou separa duplicatas por sufixo " 2"/" 3"
        (dedupe-suffix).
    .DESCRIPTION
        Porta do script pessoal "Renomear_fotos_EXIF.ps1" do Regnon (alias
        Camfix), adaptado pra rodar integrado ao menu/GUI deste script: usa
        -WhatIf/-Confirm (SupportsShouldProcess) no lugar dos antigos
        -Execute/-DryRun (mesmo comportamento — sem -WhatIf executa de
        verdade, com -WhatIf só mostra o que faria) e Write-Log/
        Grant-WriteProgress no lugar do módulo Tools.psm1 opcional (que só
        existia na máquina pessoal dele — sem ele o script original já caía
        num Write-Progress simples, que é o que esta versão sempre usa).

        Subcomandos (-Command):
          rename         Renomeia fotos/vídeos pra "<Pasta>_aa-mm-dd_NN.ext"
                          usando a data EXIF (requer exiftool no PATH,
                          https://exiftool.org). Sem data no EXIF, tenta achar
                          AAAA-MM-DD no nome atual; sem nenhuma data, usa
                          "<Pasta>_NN.ext". Por padrão só mexe em extensões de
                          foto conhecidas — use -IncludeVideos ou -AllFiles
                          pra abranger mais.
          clean          Remove espaços duplicados/nas pontas do nome dos
                          arquivos da pasta.
          emptyfolders   Remove pastas vazias (sempre recursivo, independente
                          de -Recurse).
          dedupe-suffix  Localiza arquivos "nome 2.ext"/"nome 3.ext" que já
                          têm um "nome.ext" original na mesma pasta e MOVE
                          (não deleta) pra uma subpasta _DUPLICADOS_PADRAO,
                          pra revisão.
    .PARAMETER Command
        Qual operação rodar: rename, clean, emptyfolders ou dedupe-suffix.
    .PARAMETER Path
        Pasta-raiz onde operar.
    .PARAMETER Recurse
        Inclui subpastas (não se aplica a emptyfolders, que já é sempre recursivo).
    .PARAMETER IncludeVideos
        (Só pra -Command rename) Além de fotos, também renomeia vídeos pela data EXIF.
    .PARAMETER AllFiles
        (Só pra -Command rename) Renomeia QUALQUER arquivo pela data EXIF/nome, não só fotos/vídeos conhecidos.
    .EXAMPLE
        Invoke-CamFix -Command rename -Path 'D:\Fotos\Viagem' -Recurse
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('rename', 'clean', 'emptyfolders', 'dedupe-suffix')]
        [string]$Command,

        [Parameter(Mandatory = $true)]
        [string]$Path,

        [switch]$Recurse,
        [switch]$IncludeVideos,
        [switch]$AllFiles
    )

    # --- Helpers locais (escopo só desta função) ---
    function Get-UniqueNameInFolder {
        param([string]$Directory, [string]$BaseName, [string]$Extension, [string]$CurrentName)
        $candidate = $BaseName + $Extension
        # Idempotência: se o nome desejado já é o do próprio arquivo, mantém
        if ($CurrentName -and $candidate -ieq $CurrentName) { return $candidate }
        $targetPath = Join-Path $Directory $candidate
        if (-not (Test-Path -LiteralPath $targetPath)) { return $candidate }
        $i = 2
        do {
            $candidate = "{0}_{1:D2}{2}" -f $BaseName, $i, $Extension
            $targetPath = Join-Path $Directory $candidate
            $i++
        } while (Test-Path -LiteralPath $targetPath)
        return $candidate
    }
    function Get-CamFixFiles {
        param([string]$Root, [switch]$Recurse)
        if ($Recurse) { Get-ChildItem -LiteralPath $Root -File -Recurse | Sort-Object FullName }
        else { Get-ChildItem -LiteralPath $Root -File | Sort-Object Name }
    }

    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Log "Pasta não encontrada: $Path" -Type Error
        return
    }

    $activity = "CamFix ($Command)"

    try {
        switch ($Command) {
            'rename' {
                if (-not (Get-Command exiftool -ErrorAction SilentlyContinue)) {
                    Write-Log "exiftool não encontrado no PATH. Instale em https://exiftool.org e adicione ao PATH do sistema." -Type Error
                    return
                }
                $folderName = Split-Path $Path -Leaf
                $files = Get-CamFixFiles -Root $Path -Recurse:$Recurse
                $photoExt = @('jpg', 'jpeg', 'png', 'gif', 'webp', 'heic', 'tif', 'tiff', 'bmp')
                $videoExt = @('mp4', 'mov', 'm4v', 'avi', '3gp', '3gpp', 'mkv', 'wmv')
                $counterByDay = @{}
                $noDateCounter = 0
                $total = $files.Count
                $i = 0
                $renomeados = 0
                foreach ($f in $files) {
                    $i++
                    if ($i % 25 -eq 0 -or $i -eq $total) {
                        Grant-WriteProgress -Activity $activity -Status "$i/$total - $($f.Name)" -PercentComplete ([math]::Round(($i / [math]::Max(1, $total)) * 100))
                    }
                    $ext = $f.Extension.TrimStart('.').ToLowerInvariant()
                    if (-not $AllFiles) {
                        $isPhoto = $photoExt -contains $ext
                        $isVideo = $videoExt -contains $ext
                        if (-not $isPhoto -and -not ($IncludeVideos -and $isVideo)) { continue }
                    }
                    $dt = $null
                    try {
                        # DateTimeOriginal (fotos) e CreateDate (vídeos); pega o primeiro valor não vazio
                        $exif = exiftool -DateTimeOriginal -CreateDate -s -s -s "$($f.FullName)" 2>$null | Where-Object { $_ } | Select-Object -First 1
                        if ($exif) {
                            # Tolera subsegundos (.45), fuso (-03:00 / Z) e rejeita 0000:00:00
                            $txt = ([string]$exif) -replace '^\s*(\d{4}:\d{2}:\d{2} \d{2}:\d{2}:\d{2}).*$', '$1'
                            $o = [datetime]::MinValue
                            if ([datetime]::TryParseExact($txt, 'yyyy:MM:dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$o)) { $dt = $o }
                            else { Write-Log "EXIF sem data válida em '$($f.Name)': '$exif'" -Type Warning }
                        }
                    } catch {
                        Write-Log "Falha ao ler EXIF de '$($f.Name)': $($_.Exception.Message)" -Type Warning
                        $dt = $null
                    }
                    if (-not $dt) {
                        # Data no nome (AAAA-MM-DD) ou no padrão gerado por esta função (_aa-MM-dd_NN); data inválida não aborta
                        $d = [datetime]::MinValue
                        $m = [regex]::Match($f.BaseName, '(?<!\d)(?<D>\d{4}-\d{2}-\d{2})(?!\d)')
                        if ($m.Success -and [datetime]::TryParseExact($m.Groups['D'].Value, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$d)) { $dt = $d.AddHours(12) }
                        else {
                            $m2 = [regex]::Match($f.BaseName, '_(?<D>\d{2}-\d{2}-\d{2})_\d{2}$')
                            if ($m2.Success -and [datetime]::TryParseExact($m2.Groups['D'].Value, 'yy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$d)) { $dt = $d.AddHours(12) }
                        }
                    }
                    if ($dt) {
                        $datePart = $dt.ToString('yy-MM-dd')
                        if (-not $counterByDay.ContainsKey($datePart)) { $counterByDay[$datePart] = 1 } else { $counterByDay[$datePart]++ }
                        $seq = $counterByDay[$datePart].ToString('D2')
                        $baseFinal = "{0}_{1}_{2}" -f $folderName, $datePart, $seq
                    } else {
                        $noDateCounter++
                        $baseFinal = "{0}_{1}" -f $folderName, $noDateCounter.ToString('D2')
                    }
                    $newName = Get-UniqueNameInFolder -Directory $f.DirectoryName -BaseName $baseFinal -Extension $f.Extension -CurrentName $f.Name
                    if ($newName -eq $f.Name) { continue }
                    if ($PSCmdlet.ShouldProcess($f.FullName, "renomear para '$newName'")) {
                        if (-not (Test-ModoSimulacao)) {
                            try {
                                Rename-Item -LiteralPath $f.FullName -NewName $newName -ErrorAction Stop
                                $renomeados++
                                Write-Log "Renomeado: '$($f.Name)' -> '$newName'" -Type Success
                            } catch {
                                Write-Log "ERRO ao renomear '$($f.Name)': $($_.Exception.Message)" -Type Error
                            }
                        } else {
                            Write-Log "Modo WhatIf: '$($f.Name)' seria renomeado para '$newName'." -Type Debug
                        }
                    }
                }
                Write-Log "CamFix rename concluído: $renomeados arquivo(s) renomeado(s) de $total analisado(s)." -Type Success
            }
            'clean' {
                $files = Get-CamFixFiles -Root $Path -Recurse:$Recurse
                $total = $files.Count
                $i = 0
                $renomeados = 0
                foreach ($f in $files) {
                    $i++
                    if ($i % 50 -eq 0 -or $i -eq $total) {
                        Grant-WriteProgress -Activity $activity -Status "$i/$total - $($f.Name)" -PercentComplete ([math]::Round(($i / [math]::Max(1, $total)) * 100))
                    }
                    $newBase = ($f.BaseName -replace '\s+', ' ').Trim()
                    $newName = $newBase + $f.Extension.ToLower()
                    if ($newName -eq $f.Name) { continue }
                    if ($PSCmdlet.ShouldProcess($f.FullName, "renomear para '$newName'")) {
                        if (-not (Test-ModoSimulacao)) {
                            try {
                                Rename-Item -LiteralPath $f.FullName -NewName $newName -ErrorAction Stop
                                $renomeados++
                                Write-Log "Renomeado: '$($f.Name)' -> '$newName'" -Type Success
                            } catch {
                                Write-Log "ERRO ao renomear '$($f.Name)': $($_.Exception.Message)" -Type Error
                            }
                        } else {
                            Write-Log "Modo WhatIf: '$($f.Name)' seria renomeado para '$newName'." -Type Debug
                        }
                    }
                }
                Write-Log "CamFix clean concluído: $renomeados arquivo(s) renomeado(s) de $total analisado(s)." -Type Success
            }
            'emptyfolders' {
                $dirs = Get-ChildItem -LiteralPath $Path -Directory -Recurse | Sort-Object FullName -Descending
                $total = $dirs.Count
                $i = 0
                $removidas = 0
                foreach ($d in $dirs) {
                    $i++
                    if ($i % 50 -eq 0 -or $i -eq $total) {
                        Grant-WriteProgress -Activity $activity -Status "$i/$total - $($d.Name)" -PercentComplete ([math]::Round(($i / [math]::Max(1, $total)) * 100))
                    }
                    $errLista = $null
                    $items = Get-ChildItem -LiteralPath $d.FullName -Force -ErrorAction SilentlyContinue -ErrorVariable errLista
                    if ($errLista) { Write-Log "Sem acesso a '$($d.FullName)', ignorada." -Type Warning; continue }
                    if (@($items).Count -ne 0) { continue }
                    if ($PSCmdlet.ShouldProcess($d.FullName, "remover pasta vazia")) {
                        if (-not (Test-ModoSimulacao)) {
                            try {
                                Remove-Item -LiteralPath $d.FullName -Force -ErrorAction Stop
                                $removidas++
                                Write-Log "Pasta vazia removida: '$($d.FullName)'" -Type Success
                            } catch {
                                Write-Log "ERRO ao remover '$($d.FullName)': $($_.Exception.Message)" -Type Error
                            }
                        } else {
                            Write-Log "Modo WhatIf: pasta vazia '$($d.FullName)' seria removida." -Type Debug
                        }
                    }
                }
                Write-Log "CamFix emptyfolders concluído: $removidas pasta(s) vazia(s) removida(s)." -Type Success
            }
            'dedupe-suffix' {
                $dupDir = Join-Path $Path '_DUPLICADOS_PADRAO'
                $files = Get-CamFixFiles -Root $Path -Recurse:$Recurse | Where-Object { -not $_.FullName.StartsWith($dupDir + '\', [StringComparison]::OrdinalIgnoreCase) }
                $total = $files.Count
                $i = 0
                $movidos = 0
                foreach ($f in $files) {
                    $i++
                    if ($i % 50 -eq 0 -or $i -eq $total) {
                        Grant-WriteProgress -Activity $activity -Status "$i/$total - $($f.Name)" -PercentComplete ([math]::Round(($i / [math]::Max(1, $total)) * 100))
                    }
                    $m = [regex]::Match($f.BaseName, '^(?<base>.+?)\s(?<n>\d+)$')
                    if (-not $m.Success) { continue }
                    $orig = Join-Path $f.DirectoryName ($m.Groups['base'].Value + $f.Extension)
                    if (-not (Test-Path -LiteralPath $orig)) { continue }
                    # Só é duplicata se o conteúdo for idêntico ao original (tamanho e hash)
                    try {
                        if ((Get-Item -LiteralPath $orig).Length -ne $f.Length) { continue }
                        if ((Get-FileHash -LiteralPath $orig -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash) { continue }
                    } catch {
                        Write-Log "Não foi possível comparar '$($f.Name)' com o original: $($_.Exception.Message)" -Type Warning
                        continue
                    }
                    if ($PSCmdlet.ShouldProcess($f.FullName, "mover para '$dupDir' (duplicata de '$(Split-Path $orig -Leaf)')")) {
                        if (-not (Test-ModoSimulacao)) {
                            try {
                                if (-not (Test-Path -LiteralPath $dupDir)) { New-Item -ItemType Directory -Path $dupDir -Force -ErrorAction Stop | Out-Null }
                                $target = Join-Path $dupDir $f.Name
                                $k = 1
                                while (Test-Path -LiteralPath $target) {
                                    $target = Join-Path $dupDir ("{0}__dup{1}{2}" -f $f.BaseName, $k, $f.Extension)
                                    $k++
                                }
                                Move-Item -LiteralPath $f.FullName -Destination $target -ErrorAction Stop
                                $movidos++
                                Write-Log "Duplicata movida: '$($f.Name)' -> '$dupDir'" -Type Success
                            } catch {
                                Write-Log "ERRO ao mover '$($f.Name)': $($_.Exception.Message)" -Type Error
                            }
                        } else {
                            Write-Log "Modo WhatIf: '$($f.Name)' seria movido para '$dupDir' (duplicata de '$(Split-Path $orig -Leaf)')." -Type Debug
                        }
                    }
                }
                Write-Log "CamFix dedupe-suffix concluído: $movidos arquivo(s) movido(s) de $total analisado(s)." -Type Success
            }
        }
    } catch {
        Write-Log "ERRO GERAL no CamFix ($Command): $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
        Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
    } finally {
        Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
    }
}

function Clear-WUCache {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Iniciando limpeza de cache do Windows Update..." -Type Info
    $activity = "Limpeza de Cache do Windows Update"
    $currentStep = 1
    $totalSteps = 3

    if ($PSCmdlet.ShouldProcess("cache do Windows Update", "limpar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Parando serviço 'wuauserv'..." -PercentComplete (($currentStep / $totalSteps) * 100)
            Write-Log "Parando serviço 'wuauserv'..." -Type Info
            if (-not (Test-ModoSimulacao)) {
                # -ErrorAction Stop: falha real ao parar o serviço cai no catch em vez de passar em silêncio.
                Stop-Service wuauserv -Force -ErrorAction Stop
            } else {
                Write-Log "Modo WhatIf: Serviço 'wuauserv' seria parado." -Type Debug
            }
            $currentStep++

            Grant-WriteProgress -Activity $activity -Status "Removendo conteúdo de 'SoftwareDistribution\Download'..." -PercentComplete (($currentStep / $totalSteps) * 100)
            Write-Log "Removendo conteúdo de '$env:SystemRoot\SoftwareDistribution\Download\'..." -Type Info
            if (-not (Test-ModoSimulacao)) {
                # -ErrorAction Stop: pasta bloqueada é registrada, não deixa o WU inconsistente sem aviso.
                Remove-Item "$env:SystemRoot\SoftwareDistribution\Download\*" -Recurse -Force -ErrorAction Stop
            } else {
                Write-Log "Modo WhatIf: Conteúdo de 'SoftwareDistribution\Download' seria removido." -Type Debug
            }
            $currentStep++

            Grant-WriteProgress -Activity $activity -Status "Iniciando serviço 'wuauserv'..." -PercentComplete (($currentStep / $totalSteps) * 100)
            Write-Log "Iniciando serviço 'wuauserv'..." -Type Info
            if (-not (Test-ModoSimulacao)) {
                Start-Service wuauserv -ErrorAction SilentlyContinue
            } else {
                Write-Log "Modo WhatIf: Serviço 'wuauserv' seria iniciado." -Type Debug
            }
            Write-Log "Cache do Windows Update limpo." -Type Success

        } catch {
            Write-Log "ERRO ao limpar cache do Windows Update: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            # O wuauserv é sempre religado, mesmo se a remoção acima falhou (não deixa o Windows Update parado).
            if (-not (Test-ModoSimulacao)) {
                try { if ((Get-Service wuauserv -ErrorAction SilentlyContinue).Status -ne 'Running') { Start-Service wuauserv -ErrorAction SilentlyContinue } } catch {}
            }
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Optimize-Volumes {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Iniciando otimização de volumes (desfragmentação/retrim)..." -Type Info
    $activity = "Otimização de Volumes"
    $volumes = @(Get-Volume | Where-Object { $_.DriveType -eq 'Fixed' -and $_.DriveLetter })
    $totalVolumes = $volumes.Count
    $volumeCount = 0

    if ($PSCmdlet.ShouldProcess("volumes do disco", "otimizar")) {
        try {
            foreach ($vol in $volumes) {
                $volumeCount++
                $percentComplete = ($volumeCount / $totalVolumes) * 100
                $statusMessage = "Otimizando volume $($vol.DriveLetter):\"

                # try por volume: um erro em um volume não derruba os demais
                try {
                    Grant-WriteProgress -Activity $activity -Status $statusMessage -PercentComplete $percentComplete
                    Write-Log "Otimizando volume $($vol.DriveLetter):\" -Type Info

                    if (-not (Test-ModoSimulacao)) {
                        # Tipo de mídia (SSD/HDD) do disco físico do volume
                        $midia = $null
                        try {
                            $disco = Get-Partition -DriveLetter $vol.DriveLetter -ErrorAction Stop | Get-Disk -ErrorAction Stop | Get-PhysicalDisk -ErrorAction Stop
                            $midia = "$($disco.MediaType)"
                        } catch { $midia = $null }

                        if ($vol.FileSystem -eq "FAT32" -or $vol.FileSystem -eq "exFAT") {
                            Write-Log "Volume $($vol.DriveLetter): é $($vol.FileSystem). Desfragmentação/ReTrim não aplicável via Optimize-Volume. Pulando." -Type Warning
                        } elseif ($midia -eq 'SSD') {
                            Write-Log "Executando ReTrim em SSD: $($vol.DriveLetter):\" -Type Debug
                            Optimize-Volume -DriveLetter $vol.DriveLetter -ReTrim -Verbose:$false -ErrorAction Stop
                        } elseif ($midia -eq 'HDD' -and $vol.FileSystem -eq "NTFS") {
                            Write-Log "Desfragmentando HDD NTFS: $($vol.DriveLetter):\" -Type Debug
                            Optimize-Volume -DriveLetter $vol.DriveLetter -Defrag -Verbose:$false -ErrorAction Stop
                        } else {
                            Write-Log "Volume $($vol.DriveLetter): tipo de mídia '$midia' não identificado com segurança. Pulando para não desfragmentar SSD." -Type Warning
                        }
                    } else {
                        Write-Log "Modo WhatIf: Volume $($vol.DriveLetter): seria otimizado (ReTrim em SSD, Defrag em HDD)." -Type Debug
                    }
                } catch {
                    Write-Log "ERRO ao otimizar o volume $($vol.DriveLetter): $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
                }
            }
            Write-Log "Otimização de volumes concluída." -Type Success

        } catch {
            Write-Log "ERRO ao otimizar volumes: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
            Write-Log "Verifique se o PowerShell está rodando como Administrador e se os volumes não estão bloqueados." -Type Info
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Clear-WinSxS {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param()
    Write-Log "Iniciando limpeza de WinSxS (Limpeza de Componentes com ResetBase)..." -Type Info
    $activity = "Limpeza de WinSxS"
    if ($PSCmdlet.ShouldProcess("WinSxS", "limpar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Executando DISM para limpeza de componentes (pode demorar)..." -PercentComplete 25
            Write-Log "Executando Dism.exe /online /Cleanup-Image /StartComponentCleanup /ResetBase (isso pode levar bastante tempo!)..." -Type Warning
            if (-not (Test-ModoSimulacao)) {
                # O comando DISM não fornece feedback de progresso nativo fácil para Grant-WriteProgress
                # mas o Out-Null evita que sua saída polua o console.
                $process = Start-Process -FilePath "Dism.exe" -ArgumentList "/online /Cleanup-Image /StartComponentCleanup /ResetBase" -WindowStyle Hidden -Wait -PassThru
                if ($process.ExitCode -ne 0) {
                    throw "Comando DISM falhou com código de saída $($process.ExitCode)."
                }
            } else {
                Write-Log "Modo WhatIf: DISM /Cleanup-Image /StartComponentCleanup /ResetBase seria executado." -Type Debug
            }
            Write-Log "WinSxS limpo." -Type Success
        } catch {
            Write-Log "ERRO ao limpar WinSxS: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
            Write-Log "Verifique se o PowerShell está rodando como Administrador." -Type Info
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function New-ChkDsk {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Agendando verificação de disco no próximo reinício para o disco do sistema ($env:SystemDrive)..." -Type Info
    $activity = "Agendamento de ChkDsk"
    if ($PSCmdlet.ShouldProcess("chkdsk no próximo reinício", "agendar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Agendando verificação de disco..." -PercentComplete 50
            if (-not (Test-ModoSimulacao)) {
                $drv = $env:SystemDrive
                # Método 1: marca o volume como "sujo"; o autochk roda a verificação no próximo boot.
                $saida = & fsutil.exe dirty set $drv 2>&1 | Out-String
                $codigo = $LASTEXITCODE
                if ($codigo -ne 0) {
                    # Método 2: chkdsk com 'Y' respondendo o prompt de agendamento
                    Write-Log "fsutil dirty set falhou (código $codigo). Tentando chkdsk com confirmação automática..." -Type Warning
                    $saida = 'Y' | & chkdsk.exe $drv /f 2>&1 | Out-String
                }
                # Confere o resultado real: fsutil dirty query informa se o volume está marcado
                $consulta = & fsutil.exe dirty query $drv 2>&1 | Out-String
                if ($consulta -match '(?i)(is dirty|est[aá] sujo)' -and $consulta -notmatch '(?i)(NOT Dirty|n[aã]o est[aá] sujo)') {
                    Write-Log "Verificação de disco ($drv) agendada para o próximo reinício (confirmada por fsutil dirty query)." -Type Success
                } elseif ($saida -match '(?i)(next time the system restarts|pr[oó]xima reinicializa|scheduled)') {
                    Write-Log "Verificação de disco ($drv) agendada para o próximo reinício (confirmada pela saída do chkdsk)." -Type Success
                } else {
                    Write-Log "AVISO: não foi possível confirmar o agendamento do chkdsk em $drv. Saída: $saida" -Type Warning
                }
            } else {
                Write-Log "Modo WhatIf: a verificação de disco de $env:SystemDrive seria agendada para o próximo reinício." -Type Debug
            }
        } catch {
            Write-Log "ERRO ao agendar chkdsk: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
            Write-Log "Verifique se o PowerShell está rodando como Administrador." -Type Info
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Remove-WindowsOld {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Iniciando remoção da pasta Windows.old..." -Type Info
    $activity = "Remoção de Windows.old"
    if ($PSCmdlet.ShouldProcess("pasta Windows.old", "remover")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Verificando existência da pasta Windows.old..." -PercentComplete 25
            if (Test-Path "$env:SystemDrive\Windows.old") {
                Grant-WriteProgress -Activity $activity -Status "Removendo pasta Windows.old (pode demorar)..." -PercentComplete 50
                Write-Log "Removendo '$env:SystemDrive\Windows.old'..." -Type Info
                if (-not (Test-ModoSimulacao)) {
                    # Remoção parcial é possível (ACL do TrustedInstaller, arquivos em uso): erros ficam visíveis e o resultado é conferido.
                    Remove-Item "$env:SystemDrive\Windows.old" -Force -Recurse -ErrorAction Continue
                    if (Test-Path "$env:SystemDrive\Windows.old") {
                        Write-Log "AVISO: Windows.old NÃO foi removido por completo (ACL do TrustedInstaller ou arquivos em uso). Use a Limpeza de Disco ou takeown/icacls." -Type Warning
                    } else {
                        Write-Log "Windows.old removido." -Type Success
                    }
                } else {
                    Write-Log "Modo WhatIf: Pasta '$env:SystemDrive\Windows.old' seria removida." -Type Debug
                }
            } else {
                Write-Log "Pasta Windows.old não encontrada. Nenhuma ação necessária." -Type Info
            }
        } catch {
            Write-Log "ERRO ao remover Windows.old: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
            Write-Log "Pode ser necessário reiniciar em modo de recuperação ou usar a Limpeza de Disco para remover." -Type Info
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Clear-DeepSystemCleanup {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Iniciando limpeza profunda do sistema (logs, etc.)..." -Type Info
    $activity = "Limpeza Profunda do Sistema"
    $currentStep = 1
    $totalSteps = 2
    if ($PSCmdlet.ShouldProcess("limpeza profunda do sistema", "executar")) {
        try {
            # REMOVIDO: A limpeza do cache de update já é tratada por Clear-WUCache. Não duplicar aqui.
            Grant-WriteProgress -Activity $activity -Status "Removendo arquivos de log antigos e não essenciais..." -PercentComplete (($currentStep / $totalSteps) * 100)
            Write-Log "Removendo arquivos de log antigos e não essenciais (ex: logs de INF, CBS) - isso pode demorar um pouco..." -Type Info # Aviso adicional
            $logPaths = @(
                "$env:SystemRoot\Logs\CBS\*.log",
                "$env:SystemRoot\Logs\DISM\*.log",
                "$env:SystemRoot\Logs\WindowsUpdate\*.log",
                "$env:SystemRoot\Minidump\*.dmp", # Arquivos de despejo de memória
                "$env:SystemRoot\Memory.dmp",     # Arquivo de despejo de memória completo
                "$env:ProgramData\Microsoft\Windows Defender\Scans\History\Service\*.log", # Logs do Defender
                "$env:TEMP\*.log",
                "$env:TEMP\*.tmp",
                "$env:TEMP\*.etl",
                "$env:SystemRoot\Temp\*.log",
                "$env:SystemRoot\Temp\*.tmp",
                "$env:SystemRoot\Temp\*.etl"
            )

            foreach ($path in $logPaths) {
                if (Test-Path $path) {
                    Write-Log "Tentando remover itens em $path" -Type Debug
                    if (-not (Test-ModoSimulacao)) {
                        # Iterar e remover individualmente
                        Get-ChildItem -Path $path -ErrorAction SilentlyContinue | ForEach-Object {
                            try {
                                Remove-Item $_.FullName -Force -Recurse -ErrorAction Stop # Use -Recurse se for um diretório e Force
                            } catch {
                                Write-Log "AVISO: Não foi possível remover '$($_.FullName)': $($_.Exception.Message)" -Type Warning
                            }
                        }
                    } else {
                        Write-Log "Modo WhatIf: Itens em $path seriam removidos." -Type Debug
                    }
                }
            }
            $currentStep++

            Grant-WriteProgress -Activity $activity -Status "Executando limpeza de disco (cleanmgr) para arquivos de sistema (pode demorar MUITO!)..." -PercentComplete (($currentStep / $totalSteps) * 100) # Aviso mais forte
            Write-Log "Executando cleanmgr /sagerun:1 (para limpeza de disco de sistema). ATENÇÃO: Essa etapa pode levar DEZENAS DE MINUTOS ou mais, dependendo do estado do sistema. Por favor, aguarde." -Type Warning # Mensagem mais detalhada
            if (-not (Test-ModoSimulacao)) {
                $process = Start-Process -FilePath "cleanmgr.exe" -ArgumentList "/sagerun:1" -WindowStyle Hidden -Wait -PassThru
                if ($process.ExitCode -ne 0) {
                    Write-Log "AVISO: cleanmgr /sagerun:1 pode ter terminado com erros (código de saída: $($process.ExitCode))." -Type Warning
                }
            } else {
                Write-Log "Modo WhatIf: cleanmgr /sagerun:1 seria executado para limpeza de sistema." -Type Debug
            }

            Write-Log "Limpeza profunda do sistema concluída." -Type Success

        } catch {
            Write-Log "ERRO durante a limpeza profunda do sistema: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
            Write-Log "Verifique se o PowerShell está rodando como Administrador." -Type Info
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}


function Clear-PrintSpooler {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Iniciando limpeza do spooler de impressão..." -Type Info
    $activity = "Limpeza do Spooler de Impressão"
    $currentStep = 1
    $totalSteps = 3

    if ($PSCmdlet.ShouldProcess("spooler de impressão", "limpar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Parando serviço 'Spooler' (aguardando até 30s)..." -PercentComplete (($currentStep / $totalSteps) * 100)
            Write-Log "Tentando parar serviço 'Spooler'..." -Type Info

            if (-not (Test-ModoSimulacao)) {
                # Tenta parar o serviço, com retries
                $serviceStopped = $false
                for ($i = 0; $i -lt 6; $i++) { # Tenta 6 vezes, com 5s de espera = 30s
                    try {
                        Stop-Service -Name Spooler -Force -ErrorAction Stop
                        # Aguarda um pouco para garantir que o serviço realmente parou
                        Start-Sleep -Seconds 2
                        if ((Get-Service -Name Spooler).Status -eq 'Stopped') {
                            $serviceStopped = $true
                            Write-Log "Serviço 'Spooler' parado com sucesso." -Type Debug
                            break
                        }
                    } catch {
                        Write-Log "AVISO: Falha ao parar serviço 'Spooler' (tentativa $($i+1)/6): $($_.Exception.Message)" -Type Warning
                        Start-Sleep -Seconds 5
                    }
                }
                if (-not $serviceStopped) {
                    throw "Não foi possível parar o serviço 'Spooler' após múltiplas tentativas; limpeza abortada (arquivos não removidos)."
                }
            } else {
                Write-Log "Modo WhatIf: Serviço 'Spooler' seria parado." -Type Debug
            }
            $currentStep++

            Grant-WriteProgress -Activity $activity -Status "Removendo arquivos da fila de impressão..." -PercentComplete (($currentStep / $totalSteps) * 100)
            Write-Log "Removendo arquivos da fila de impressão em '$env:SystemRoot\System32\spool\PRINTERS\'..." -Type Info
            if (-not (Test-ModoSimulacao)) {
                # Tenta remover arquivos individualmente para maior resiliência
                Get-ChildItem -Path "$env:SystemRoot\System32\spool\PRINTERS\*" -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
                    try {
                        Remove-Item $_.FullName -Force -ErrorAction Stop
                        # Write-Log "Removido: $($_.FullName)" -Type Debug # Habilitar para depuração detalhada
                    } catch {
                        Write-Log "AVISO: Não foi possível remover '$($_.FullName)': $($_.Exception.Message)" -Type Warning
                    }
                }
            } else {
                Write-Log "Modo WhatIf: Arquivos da fila de impressão seriam removidos." -Type Debug
            }
            Write-Log "Remoção de arquivos da fila de impressão tentada. Alguns podem ter permanecido se estavam bloqueados." -Type Info
            $currentStep++

            Write-Log "Spooler de impressão limpo com sucesso." -Type Success

        } catch {
            Write-Log "ERRO ao limpar spooler de impressão: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            # Sempre religa o Spooler (mesmo após erro), exceto em simulação
            if (-not (Test-ModoSimulacao)) {
                Grant-WriteProgress -Activity $activity -Status "Iniciando serviço 'Spooler'..." -PercentComplete 90
                Write-Log "Iniciando serviço 'Spooler'..." -Type Info
                Start-Service -Name Spooler -ErrorAction SilentlyContinue
                if ((Get-Service -Name Spooler -ErrorAction SilentlyContinue).Status -ne 'Running') {
                    Write-Log "AVISO: O serviço 'Spooler' pode não ter iniciado corretamente." -Type Warning
                }
            } else {
                Write-Log "Modo WhatIf: Serviço 'Spooler' seria iniciado." -Type Debug
            }
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}


function Clear-Prefetch {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Iniciando limpeza de Prefetch..." -Type Info
    $activity = "Limpeza de Prefetch"

    if ($PSCmdlet.ShouldProcess("cache Prefetch", "limpar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Verificando existência da pasta Prefetch..." -PercentComplete 25
            $prefetchPath = "$env:SystemRoot\Prefetch"

            if (Test-Path $prefetchPath) {
                # Excluir o layout.ini, que é protegido e não deve ser removido
                # Para evitar erros desnecessários e garantir que ele não tente remover a pasta inteira
                $excludePath = Join-Path $prefetchPath "Layout.ini"

                Grant-WriteProgress -Activity $activity -Status "Removendo arquivos Prefetch (excluindo Layout.ini)..." -PercentComplete 50
                Write-Log "Removendo arquivos em '$prefetchPath\' (exceto Layout.ini) - isso pode demorar um pouco em sistemas com muitos arquivos..." -Type Info

                if (-not (Test-ModoSimulacao)) {
                    Get-ChildItem -Path "$prefetchPath\*" -File -Exclude "Layout.ini" -ErrorAction SilentlyContinue | ForEach-Object {
                        try {
                            Remove-Item $_.FullName -Force -ErrorAction Stop
                            # Write-Log "Removido: $($_.FullName)" -Type Debug # Habilitar para depuração detalhada
                        } catch {
                            Write-Log "AVISO: Não foi possível remover '$($_.FullName)': $($_.Exception.Message)" -Type Warning
                        }
                    }
                    # Tenta remover subpastas, se houver
                    Get-ChildItem -Path "$prefetchPath\*" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                        try {
                            Remove-Item $_.FullName -Force -Recurse -ErrorAction Stop
                            # Write-Log "Removida pasta: $($_.FullName)" -Type Debug # Habilitar para depuração detalhada
                        } catch {
                            Write-Log "AVISO: Não foi possível remover pasta '$($_.FullName)': $($_.Exception.Message)" -Type Warning
                        }
                    }
                } else {
                    Write-Log "Modo WhatIf: Arquivos Prefetch (exceto Layout.ini) seriam removidos." -Type Debug
                }
                Write-Log "Limpeza da pasta Prefetch concluída. Alguns arquivos podem ter sido ignorados se estivessem em uso." -Type Success
            } else {
                Write-Log "Pasta Prefetch não encontrada. Nenhuma ação necessária." -Type Info
            }
        } catch {
            Write-Log "ERRO ao limpar Prefetch: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Grant-WindowsUpdates {
    # Sem prompt (roda desatendido e na GUI). Modo padrão seguro = Listar.
    # Reinício só acontece com -AutoReboot; sem ele usa -IgnoreReboot.
    [CmdletBinding(SupportsShouldProcess=$true)]
    param(
        [ValidateSet('Todas','Criticas','Listar')][string]$Modo = 'Listar',
        [switch]$AutoReboot
    )
    Write-Log "Iniciando o gerenciamento de atualizações do Windows (modo: $Modo)." -Type Info
    $activity = "Gerenciamento de Atualizações do Windows"

    if ($PSCmdlet.ShouldProcess("atualizações do Windows", "gerenciar ($Modo)")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Verificando e instalando o módulo PSWindowsUpdate..." -PercentComplete 10
            # 1. Verificar e instalar o módulo PSWindowsUpdate
            if (-not (Get-Module -ListAvailable -Name PSWindowsUpdate)) {
                Write-Log "Módulo PSWindowsUpdate não encontrado. Tentando instalar do PowerShell Gallery..." -Type Warning
                try {
                    Install-Module -Name PSWindowsUpdate -Force -AllowClobber -Scope AllUsers -ErrorAction Stop
                    Write-Log "Módulo PSWindowsUpdate instalado com sucesso!" -Type Success
                } catch {
                    Write-Log "ERRO: Não foi possível instalar o módulo PSWindowsUpdate: $($_.Exception.Message)" -Type Error
                    Write-Log "As atualizações não poderão ser gerenciadas automaticamente." -Type Error
                    return # Sai da função se a instalação falhar
                }
            } else {
                Write-Log "Módulo PSWindowsUpdate já está instalado." -Type Info
            }

            # Importar o módulo (garantir que está carregado)
            Import-Module PSWindowsUpdate -ErrorAction SilentlyContinue

            # Reinício só quando pedido explicitamente
            $reboot = if ($AutoReboot) { @{ AutoReboot = $true } } else { @{ IgnoreReboot = $true } }

            switch ($Modo) {
                'Todas' {
                    Write-Log "Buscando e instalando TODAS as atualizações..." -Type Info
                    Grant-WriteProgress -Activity $activity -Status "Instalando todas as atualizações (pode demorar)..." -PercentComplete 75
                    Get-WindowsUpdate -Install -AcceptAll @reboot | Out-Null
                    Write-Log "Processo de atualização completo (todas as atualizações)." -Type Success
                }
                'Criticas' {
                    Write-Log "Buscando e instalando atualizações CRÍTICAS e de SEGURANÇA..." -Type Info
                    Grant-WriteProgress -Activity $activity -Status "Instalando atualizações críticas e de segurança (pode demorar)..." -PercentComplete 75
                    Get-WindowsUpdate -Install -AcceptAll -CriticalUpdate -SecurityUpdate @reboot | Out-Null
                    Write-Log "Processo de atualização completo (críticas/segurança)." -Type Success
                }
                'Listar' {
                    Write-Log "Buscando atualizações disponíveis (não será instalado nada)..." -Type Info
                    Grant-WriteProgress -Activity $activity -Status "Buscando atualizações disponíveis..." -PercentComplete 75
                    $lista = Get-WindowsUpdate | Out-String
                    Write-Log "Atualizações disponíveis:`r`n$lista" -Type Info
                }
            }
            if (-not $AutoReboot -and $Modo -ne 'Listar') {
                Write-Log "Se houver reinício pendente, reinicie fora do horário de aula." -Type Info
            }
            Write-Log "Processo de gerenciamento de atualizações concluído." -Type Success

        } catch {
            Write-Log "ERRO durante o gerenciamento de atualizações: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Grant-Cleanup {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Executando rotinas de limpeza do sistema (agrupadas)..." -Type Info
    $activity = "Rotinas de Limpeza e Otimização"

    # Passos em ordem (o percentual é posição/total). Todos recebem o -WhatIf do chamador;
    # o Clear-WinSxS (ConfirmImpact High) ainda leva -Confirm:$false.
    $passos = @(
        @{ Status = "Limpeza de cache ARP...";                          Comando = 'Clear-ARP' }
        @{ Status = "Limpeza de cache DNS...";                          Comando = 'Clear-DNS' }
        @{ Status = "Limpeza de Prefetch...";                           Comando = 'Clear-Prefetch' }
        @{ Status = "Limpeza do spooler de impressão...";               Comando = 'Clear-PrintSpooler' }
        @{ Status = "Limpeza de arquivos temporários...";               Comando = 'Clear-TemporaryFiles' }
        @{ Status = "Limpeza do cache do Windows Update...";            Comando = 'Clear-WUCache' }
        @{ Status = "Limpeza do WinSxS...";                             Comando = 'Clear-WinSxS'; Extra = @{ Confirm = $false } }
        @{ Status = "Limpeza profunda do sistema (logs, etc.)...";      Comando = 'Clear-DeepSystemCleanup' }
        @{ Status = "Verificando/removendo Windows.old...";             Comando = 'Remove-WindowsOld' }
        @{ Status = "Agendando ChkDsk para o próximo reboot...";        Comando = 'New-ChkDsk' }
        @{ Status = "Otimizando volumes do disco...";                   Comando = 'Optimize-Volumes' }
    )

    if ($PSCmdlet.ShouldProcess("rotinas de limpeza agrupadas", "executar")) {
        try {
            $concluidos = 0
            foreach ($passo in $passos) {
                $concluidos++
                Grant-WriteProgress -Activity $activity -Status $passo.Status -PercentComplete (($concluidos / $passos.Count) * 100)
                $parametros = @{ WhatIf = $WhatIfPreference }
                if ($passo.Extra) { $parametros += $passo.Extra }
                & $passo.Comando @parametros
            }

            Write-Log "Todas as rotinas de limpeza e otimização foram concluídas." -Type Success
        } catch {
            Write-Log "ERRO GERAL na orquestração de limpeza: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

# endregion

#region → FUNÇÕES DE REMOÇÃO DE BLOATWARE (AJUSTADAS)

function Enable-ClassicContextMenu {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Restaurando menu de contexto clássico (Windows 11)..." -Type Info
    $activity = "Habilitar Menu de Contexto Clássico"

    if ($PSCmdlet.ShouldProcess("menu de contexto clássico", "habilitar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Aplicando ajuste de registro..." -PercentComplete 50
            if (-not (Test-ModoSimulacao)) {
                $result = reg.exe add "HKCU\Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32" /f /ve 2>&1
                if ($LASTEXITCODE -ne 0) {
                    throw "Comando reg.exe falhou: $result"
                }
                Write-Log "Menu de contexto clássico habilitado." -Type Success
                Write-Log "Pode ser necessário reiniciar o Explorer para que as mudanças sejam aplicadas." -Type Warning
            } else {
                Write-Log "Modo WhatIf: Menu de contexto clássico seria habilitado via registro." -Type Debug
            }
        } catch {
            Write-Log "ERRO ao restaurar menu de contexto clássico: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Disable-WindowsRecall {
    <#
    .SYNOPSIS
        Desabilita o recurso Windows Recall (se presente).
    .DESCRIPTION
        Esta função aplica ajustes de registro para desabilitar o Windows Recall,
        uma funcionalidade de gravação de tela e atividades.
    #>
    [CmdletBinding(SupportsShouldProcess=$true)]
    param(
       
            )
    Write-Log "Iniciando desativação do Windows Recall." -Type Info
    $activity = "Desativação do Windows Recall"

    if ($PSCmdlet.ShouldProcess("Windows Recall", "desativar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Aplicando ajustes de registro para desabilitar o Recall..." -PercentComplete 50
            Write-Log "Aplicando ajustes de registro para desabilitar o Recall..." -Type Info

            if (-not (Test-ModoSimulacao)) {
                # Desabilitar Recall (Windows 11 24H2+)
                $regPathRecall = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\Recall"
                if (-not (Test-Path $regPathRecall)) { New-Item -Path $regPathRecall -Force -ErrorAction SilentlyContinue | Out-Null }
                Set-ItemProperty -Path $regPathRecall -Name "Debugger" -Value "cmd.exe /k echo Recall is disabled && exit" -Force -ErrorAction SilentlyContinue

                # Outras chaves de desativação que podem aparecer em futuras versões
                Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" -Name "RecallEnabled" -Value 0 -Force -ErrorAction SilentlyContinue
                
                New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" -ErrorAction SilentlyContinue | Out-Null # Garante que a chave existe
                Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" -Name "DisableRecall" -Value 1 -Force -ErrorAction SilentlyContinue
                
                Write-Log "Ajustes de registro para Windows Recall aplicados." -Type Success
            } else {
                Write-Log "Modo WhatIf: Ajustes de registro para desabilitar Recall seriam aplicados." -Type Debug
            }

            Write-Log "Windows Recall desativado com sucesso." -Type Success

        } catch {
            Write-Log "ERRO durante a desativação do Windows Recall: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Remove-SystemBloatware {
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
    param(
        # Lista de padrões de aplicativos AppX/UWP a serem removidos.
        # Geralmente são os nomes das famílias de pacotes ou partes deles.
        [Parameter(Mandatory=$false)]
        [string[]]$AppxBloatwareToRemove = @(
            "Microsoft.Bing*", # BingNews, BingWeather, BingSearch etc.
            "*GetHelp*",
            "*GetStarted*",
            "Microsoft.WindowsMaps",
            "*SkypeApp*",
            "*SolitaireCollection*",
            "*StickyNotes*",
            "*Wallet*",
            "*YourPhone*",
            "*WindowsFeedback*",
            "*Xbox*",
            "*ZuneMusic*",
            "*ZuneVideo*",
            "*OfficeHub*",
            "Microsoft.Office.OneNote",
            "*Paint3D*",
            "Microsoft.People",
            "*Print3D*",
            "*MixedRealityPortal*",
            "*ConnectivityStore*",
            "*DolbyAccess*",
            "*DolbyLaboratories.DolbyAccess*",
            "*Netflix*",
            "*Spotify*",
            "*TikTok*",
            "*Instagram*",
            "*Facebook*",
            "*Twitter*",
            "*WindowsDefaultLockScreen*",
            "*WindowsMail*",
            "*Microsoft.GamingApp*",
            "*GamingServices*",
            "*Windows.ContactSupport*",
            "*LinkedIn*",
            "*OutlookForWindows*"
        ),
        # Lista de aplicativos AppX/UWP a serem MANTIDOS, mesmo que correspondam a um padrão em $AppxBloatwareToRemove.
        [Parameter(Mandatory=$false)]
        [string[]]$AppxWhitelist = @(
            "Microsoft.DesktopAppInstaller", # winget
            "Microsoft.HEVCVideoExtension", # codecs
            "Microsoft.HEIFImageExtension",
            "Microsoft.AV1VideoExtension",
            "Microsoft.RawImageExtension",
            "Microsoft.VP9VideoExtensions",
            "Microsoft.WebMediaExtensions",
            "Microsoft.WebpImageExtension",
            "Microsoft.LockApp",
            "Microsoft.NET.Native.Framework.2.2", # Exemplo de versão, você pode precisar ajustar para *
            "Microsoft.NET.Native.Runtime.2.2", # Exemplo de versão, você pode precisar ajustar para *
            "Microsoft.Paint",
            "Microsoft.Store",
            "Microsoft.UI.Xaml.2.8", # Exemplo de versão, você pode precisar ajustar para *
            "Microsoft.VCLibs.140.00", # Exemplo de versão, você pode precisar ajustar para *
            "Microsoft.Windows.Photos",
            "Microsoft.Photos",
            "Microsoft.SecHealthUI", # Defender
            "Microsoft.Windows.SecHealthUI",
            "Microsoft.WindowsAppRuntime",
            "Microsoft.WindowsStore",
            "Microsoft.StorePurchaseApp",
            "Microsoft.ScreenSketch",
            "Microsoft.Windows.ShellExperienceHost",
            "Microsoft.Windows.StartMenuExperienceHost",
            "Microsoft.WindowsAlarms",
            "Microsoft.WindowsCalculator",
            "Microsoft.WindowsCamera",
            "Microsoft.WindowsNotepad",
            "Microsoft.WindowsSoundRecorder",
            "Microsoft.WindowsTerminal"
        ),
        # Lista de nomes de exibição de aplicativos específicos a serem desinstalados (AppX ou Win32 via Winget)
        # Copilot e Teams estão aqui, e serão tratados de forma específica internamente.
        [Parameter(Mandatory=$false)]
        [string[]]$SpecificApplicationsToUninstall = @(
            "Assistência para Jogos", # Xbox Game Bar / Gaming Services
            "Clipchamp",
            "Copilot", # Sua lógica de remoção será integrada
            "Microsoft Teams",
            "Microsoft To Do",
            "Notas Autoadesivas",
            "Outlook", # Novo Outlook para Windows (UWP)
            "Solitaire Collection",
            "Xbox" # Diversos apps Xbox
            # Adicione outros apps que você queira desinstalar especificamente via Winget ou AppX se não forem pegos pelos padrões genéricos
        ),
        # Se True, tenta remover o OneDrive completamente.
        [Parameter(Mandatory=$false)]
        [switch]$RemoveOneDrive,
        # Confirma a remoção do OneDrive quando ScriptConfig.ConfirmBeforeDestructive está ativo (sem Read-Host, seguro para GUI).
        [Parameter(Mandatory=$false)]
        [switch]$ConfirmarOneDrive,
        # Se True, tenta desabilitar o Windows Recall (se presente).
        [Parameter(Mandatory=$false)]
        [switch]$DisableWindowsRecall,
        # Se True, tenta desativar/remover tarefas agendadas de bloatware/telemetria.
        [Parameter(Mandatory=$false)]
        [switch]$RemoveScheduledTasks,
        # Se True, tenta remover os pins do Menu Iniciar e Barra de Tarefas.
        [Parameter(Mandatory=$false)]
        [switch]$RemoveStartAndTaskbarPins
    )

    Write-Log "Iniciando processo de remoção de bloatware do sistema unificado..." -Type Info
    $activity = "Remoção de Bloatware do Sistema"
    $overallStep = 1
    $totalOverallSteps = 5 # Contabilizando as grandes seções: Processos, OneDrive, AppX, Específicos/Copilot/Recall, Tarefas, Pins


    # Devolve $true se o NOME do pacote está protegido pela whitelist (comparação por nome, com curinga).
    $emWhitelist = {
        param([string]$Nome)
        foreach ($w in $AppxWhitelist) { if ($Nome -like $w -or $Nome -like "$w*") { return $true } }
        return $false
    }

    if ($PSCmdlet.ShouldProcess("bloatware do sistema", "remover")) {
        try {
            # --- SEÇÃO 1: Encerrar Processos de Bloatware (Lógica de Stop-BloatwareProcesses) ---
            Grant-WriteProgress -Activity $activity -Status "Encerrando processos dispensáveis em segundo plano..." -PercentComplete (($overallStep / $totalOverallSteps) * 100)
            Write-Log "Encerrando processos dispensáveis em segundo plano..." -Type Info
            $processesToStop = @(
                "OneDrive",
                "YourPhone",
                "XboxAppServices",
                "GameBar",
                "GameBarFTServer",
                "GameBarPresenceWriter",
                "FeedbackHub",
                "PeopleApp",
                "SkypeApp",
                "Teams",
                "Clipchamp",
                "Microsoft.Copilot" # Nome potencial de processo para Copilot
            )
            $procCount = 0
            foreach ($proc in $processesToStop) {
                $procCount++
                try {
                    if (-not (Test-ModoSimulacao)) {
                        $alvos = @(Get-Process -Name "$proc*" -ErrorAction SilentlyContinue)
                        if ($alvos.Count -gt 0) {
                            try {
                                $alvos | Stop-Process -Force -ErrorAction Stop
                                Write-Log "Processo '$proc' encerrado." -Type Verbose
                            } catch {
                                Write-Log "Falha ao encerrar '$proc': $($_.Exception.Message)" -Type Warning
                            }
                        }
                    } else {
                        Write-Log "Modo WhatIf: Processo '$proc' seria encerrado." -Type Debug
                    }
                } catch {
                    Write-Log "ERRO ao encerrar processo '$proc': $($_.Exception.Message)" -Type Warning
                }
            }
            Write-Log "Encerramento de processos dispensáveis concluído." -Type Success
            $overallStep++

            # --- SEÇÃO 2: Remover OneDrive (Lógica de Grant-RemoveOneDrive) ---
            if ($RemoveOneDrive) {
                Grant-WriteProgress -Activity $activity -Status "Removendo OneDrive completamente..." -PercentComplete (($overallStep / $totalOverallSteps) * 100)
                Write-Log "Iniciando remoção completa do OneDrive..." -Type Info

                # Confirmação (chave real: ConfirmBeforeDestructive). Sem Read-Host: a GUI chama esta função.
                # Sem -ConfirmarOneDrive, a remoção do OneDrive é ignorada (a etapa é irreversível).
                $onedriveAutorizado = $true
                if ((Get-Variable -Name ScriptConfig -ErrorAction SilentlyContinue) -and $ScriptConfig.ConfirmBeforeDestructive -and -not $ConfirmarOneDrive) {
                    Write-Log "A remoção do OneDrive é irreversível. Ignorada: use -ConfirmarOneDrive para confirmar." -Type Warning
                    $onedriveAutorizado = $false
                }
                if ($onedriveAutorizado) {

                $onedriveSubSteps = 3 # Desinstalar, Remover pastas, Limpar registro
                $currentOnedriveStep = 1

                # Desinstalando OneDrive via setup
                Grant-WriteProgress -Activity $activity -Status "Desinstalando OneDrive via setup..." -PercentComplete (($currentOnedriveStep / $onedriveSubSteps) * 100)
                Write-Log "Desinstalando OneDrive para todas as arquiteturas." -Type Info
                $onedriveSetupPath_x64 = "$env:SystemRoot\SysWOW64\OneDriveSetup.exe"
                $onedriveSetupPath_x86 = "$env:SystemRoot\System32\OneDriveSetup.exe"
                if (-not (Test-ModoSimulacao)) {
                    if (Test-Path $onedriveSetupPath_x64) {
                        Write-Log "Desinstalando OneDrive (x64)..." -Type Debug
                        Start-Process -FilePath $onedriveSetupPath_x64 -ArgumentList "/uninstall" -Wait -WindowStyle Hidden -ErrorAction SilentlyContinue
                    } elseif (Test-Path $onedriveSetupPath_x86) {
                        Write-Log "Desinstalando OneDrive (x86)..." -Type Debug
                        Start-Process -FilePath $onedriveSetupPath_x86 -ArgumentList "/uninstall" -Wait -WindowStyle Hidden -ErrorAction SilentlyContinue
                    } else {
                        Write-Log "Instalador do OneDrive não encontrado. Pulando desinstalação via setup." -Type Warning
                    }
                } else {
                    Write-Log "Modo WhatIf: OneDrive seria desinstalado via setup." -Type Debug
                }
                $currentOnedriveStep++

                # Removendo pastas de dados e vestígios
                Grant-WriteProgress -Activity $activity -Status "Removendo pastas de dados e vestígios do OneDrive..." -PercentComplete (($currentOnedriveStep / $onedriveSubSteps) * 100)
                Write-Log "Removendo pastas de dados e vestígios do OneDrive." -Type Info
                $userProfiles = Get-ChildItem -Path "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue
                foreach ($profile in $userProfiles) {
                    $onedriveUserPath = Join-Path -Path $profile.FullName -ChildPath "OneDrive"
                    $onedriveLocalAppData = Join-Path -Path $profile.FullName -ChildPath "AppData\Local\Microsoft\OneDrive"
                    if (-not (Test-ModoSimulacao)) {
                        if (Test-Path -LiteralPath $onedriveUserPath) {
                            # Nunca apaga dados: só remove a pasta se estiver vazia.
                            $temArquivos = Get-ChildItem -LiteralPath $onedriveUserPath -Force -ErrorAction SilentlyContinue | Select-Object -First 1
                            if ($temArquivos) {
                                Write-Log "Pasta OneDrive de $($profile.BaseName) contém arquivos; mantida." -Type Warning
                            } else {
                                Remove-Item -LiteralPath $onedriveUserPath -Force -ErrorAction SilentlyContinue
                                Write-Log "Removida pasta OneDrive vazia de $($profile.BaseName)." -Type Debug
                            }
                        }
                        if (Test-Path $onedriveLocalAppData) {
                            Remove-Item -Path $onedriveLocalAppData -Recurse -Force -ErrorAction SilentlyContinue
                            Write-Log "Removido AppData de OneDrive de $($profile.BaseName)." -Type Debug
                        }
                    } else {
                        Write-Log "Modo WhatIf: Pastas OneDrive e AppData de $($profile.BaseName) seriam removidas." -Type Debug
                    }
                }
                $currentOnedriveStep++

                # Limpando entradas de registro do OneDrive
                Grant-WriteProgress -Activity $activity -Status "Limpando entradas de registro do OneDrive..." -PercentComplete (($currentOnedriveStep / $onedriveSubSteps) * 100)
                Write-Log "Limpando registro do OneDrive e desativando início automático." -Type Info
                $regPaths = @(
                    "HKLM:\SOFTWARE\Classes\CLSID\{018D5C66-4533-4307-9B53-2ad65C87B14B}", # OneDrive no painel de navegação
                    "HKLM:\SOFTWARE\Classes\Wow6432Node\CLSID\{018D5C66-4533-4307-9B53-2ad65C87B14B}",
                    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FolderDescriptions\{A52BBA46-A28D-493B-B034-2AFB6F3AD90C}",
                    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager\OneDrive!*"
                )
                foreach ($path in $regPaths) {
                    try {
                        if (Test-Path $path) {
                            if (-not (Test-ModoSimulacao)) {
                                Remove-Item -Path $path -Recurse -Force -ErrorAction SilentlyContinue
                                Write-Log "Limpado registro: $path" -Type Debug
                            } else {
                                Write-Log "Modo WhatIf: Registro $path seria limpo." -Type Debug
                            }
                        }
                    } catch {
                        Write-Log "Falha ao limpar registro do OneDrive ($path): $($_.Exception.Message)" -Type Warning
                    }
                }
                if (-not (Test-ModoSimulacao)) {
                    try {
                        Remove-ItemProperty -Path "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "OneDrive" -ErrorAction SilentlyContinue
                        Write-Log "Desativado início automático do OneDrive." -Type Debug
                    } catch { Write-Log "Falha ao desativar início automático do OneDrive: $($_.Exception.Message)" -Type Warning }
                } else {
                    Write-Log "Modo WhatIf: Início automático do OneDrive seria desativado." -Type Debug
                }
                Write-Log "Remoção completa do OneDrive concluída." -Type Success
                } # End if $onedriveAutorizado
            } # End if $RemoveOneDrive
            $overallStep++

            # --- SEÇÃO 3: Remover AppX/UWP genéricos (Lógica de Remove-AppxBloatware, com Test-ShouldRemovePackage integrada) ---
            Grant-WriteProgress -Activity $activity -Status "Processando remoção de AppX/UWP genéricos..." -PercentComplete (($overallStep / $totalOverallSteps) * 100)
            Write-Log "Iniciando remoção de bloatware AppX/UWP genéricos." -Type Info

            $appxSubSteps = 2
            $currentAppxSubStep = 1

            # Remover pacotes instalados para usuários existentes
            Grant-WriteProgress -Activity $activity -Status "Removendo AppX/UWP genéricos para usuários..." -PercentComplete (($currentAppxSubStep / $appxSubSteps) * 50)
            foreach ($appPattern in $AppxBloatwareToRemove) {
                Write-Log "Processando AppX (Remove-AppxPackage): '$appPattern'" -Type Verbose
                # A whitelist vale sobre o NOME de cada pacote encontrado (não sobre o padrão).
                try {
                    $packages = @(Get-AppxPackage -AllUsers -Name $appPattern -ErrorAction SilentlyContinue | Where-Object { -not (& $emWhitelist $_.Name) })
                    if ($packages.Count -gt 0) {
                        foreach ($pkg in $packages) {
                            Write-Log "Removendo AppX $($pkg.Name) (Full Name: $($pkg.PackageFullName)) para todos os usuários..." -Type Info
                            if (-not (Test-ModoSimulacao)) {
                                try { Remove-AppxPackage -Package $pkg.PackageFullName -AllUsers -ErrorAction Stop }
                                catch { Write-Log "Falha ao remover AppX $($pkg.Name): $($_.Exception.Message)" -Type Warning }
                            }
                        }
                    } else {
                        Write-Log "Aplicativo AppX '$appPattern' não encontrado para remoção (Get-AppxPackage)." -Type Debug
                    }
                } catch {
                    Write-Log "ERRO (Get/Remove-AppxPackage) para '$appPattern': $($_.Exception.Message)" -Type Error
                }
            }
            $currentAppxSubStep++

            # Remover provisionamento para novos usuários
            Grant-WriteProgress -Activity $activity -Status "Removendo provisionamento de AppX/UWP genéricos..." -PercentComplete (($currentAppxSubStep / $appxSubSteps) * 50 + 50)
            foreach ($appPattern in $AppxBloatwareToRemove) {
                Write-Log "Processando provisionamento (Remove-AppxProvisionedPackage): '$appPattern'" -Type Verbose
                try {
                    $provisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like $appPattern -and -not (& $emWhitelist $_.DisplayName) })
                    if ($provisioned.Count -gt 0) {
                        foreach ($prov in $provisioned) {
                            Write-Log "Removendo provisionamento $($prov.DisplayName) (PackageName: $($prov.PackageName))..." -Type Info
                            if (-not (Test-ModoSimulacao)) {
                                try { Remove-AppxProvisionedPackage -Online -PackageName $prov.PackageName -ErrorAction Stop | Out-Null }
                                catch { Write-Log "Falha ao remover provisionamento $($prov.DisplayName): $($_.Exception.Message)" -Type Warning }
                            }
                        }
                    } else {
                        Write-Log "Provisionamento de AppX '$appPattern' não encontrado para remoção (Get-AppxProvisionedPackage)." -Type Debug
                    }
                } catch {
                    Write-Log "ERRO (Get/Remove-AppxProvisionedPackage) para '$appPattern': $($_.Exception.Message)" -Type Error
                }
            }
            Write-Log "Remoção de bloatware AppX/UWP genéricos concluída." -Type Success
            $overallStep++

            # --- SEÇÃO 4: Desinstalar Aplicativos Específicos e Desabilitar Recall ---
            Grant-WriteProgress -Activity $activity -Status "Processando aplicativos específicos e Windows Recall..." -PercentComplete (($overallStep / $totalOverallSteps) * 100)
            Write-Log "Iniciando desinstalação de aplicativos específicos e desativação do Windows Recall." -Type Info

            # --- Desinstalação de aplicativos da lista $SpecificApplicationsToUninstall ---
            foreach ($appDisplayName in $SpecificApplicationsToUninstall) {
                Write-Log "Tentando desinstalar aplicativo específico: $($appDisplayName)" -Type Info

                # Mapeamento de nomes de exibição para padrões de pacotes AppX/Winget IDs
                $appxNamePattern = switch ($appDisplayName) {
                    "Assistência para Jogos" { "*XboxGameBar*" ; "*XboxGamingOverlay*" ; "*GamingServices*" }
                    "Clipchamp"             { "*Clipchamp*" }
                    "Copilot"               { "*Microsoft.Windows.Copilot*" ; "*MicrosoftWindows.Client.AI.Copilot*" ; "*Microsoft.549981C3F5F10*" }
                    "Microsoft Teams"       { "*MSTeams*" ; "*MicrosoftTeams*" }
                    "Microsoft To Do"       { "*MicrosoftToDo*" }
                    "Notas Autoadesivas"    { "*Microsoft.MicrosoftStickyNotes*" }
                    "Outlook"               { "*Microsoft.OutlookForWindows*" }
                    "Solitaire Collection"  { "*MicrosoftSolitaireCollection*" }
                    "Xbox"                  { "*Microsoft.XboxApp*" ; "*Microsoft.XboxGamingOverlay*" ; "*Microsoft.XboxIdentityProvider*" ; "*Microsoft.XboxSpeechToTextOverlay*" ; "*Microsoft.GamingServices*" }
                    default                 { "*$appDisplayName*" }
                }

                # Tenta desinstalar como AppX
                try {
                    $packagesToRemoveSpecific = @()
                    foreach ($pattern in $appxNamePattern) {
                        $packagesToRemoveSpecific += Get-AppxPackage -AllUsers -Name $pattern -ErrorAction SilentlyContinue
                    }
                    # Whitelist por nome do pacote; Sort-Object -Unique mantém o objeto (Name etc.)
                    $packagesToRemoveSpecific = @($packagesToRemoveSpecific | Where-Object { -not (& $emWhitelist $_.Name) } | Sort-Object PackageFullName -Unique)

                    if ($null -ne $packagesToRemoveSpecific -and $packagesToRemoveSpecific.Count -gt 0) {
                        foreach ($pkg in $packagesToRemoveSpecific) {
                            Write-Log "Removendo AppX específico $($pkg.Name) (Full Name: $($pkg.PackageFullName)) para todos os usuários..." -Type Verbose
                            if (-not (Test-ModoSimulacao)) {
                                try { Remove-AppxPackage -Package $pkg.PackageFullName -AllUsers -ErrorAction Stop }
                                catch { Write-Log "Falha ao remover AppX específico $($pkg.Name): $($_.Exception.Message)" -Type Warning }
                            }
                        }
                    } else { Write-Log "Nenhum pacote AppX específico encontrado para '$appDisplayName'." -Type Debug }
                } catch { Write-Log "ERRO (Remove-AppxPackage específico) para '$appDisplayName': $($_.Exception.Message)" -Type Error }

                # Tenta remover provisionamento de AppX específicos
                try {
                    $provisionedPackagesToRemoveSpecific = @()
                    foreach ($pattern in $appxNamePattern) {
                        $provisionedPackagesToRemoveSpecific += Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object DisplayName -like $pattern
                    }
                    $provisionedPackagesToRemoveSpecific = @($provisionedPackagesToRemoveSpecific | Where-Object { -not (& $emWhitelist $_.DisplayName) } | Sort-Object PackageName -Unique)

                    if ($null -ne $provisionedPackagesToRemoveSpecific -and $provisionedPackagesToRemoveSpecific.Count -gt 0) {
                        foreach ($prov in $provisionedPackagesToRemoveSpecific) {
                            Write-Log "Removendo provisionamento de aplicativo específico $($prov.DisplayName) (PackageName: $($prov.PackageName))..." -Type Verbose
                            if (-not (Test-ModoSimulacao)) {
                                try { Remove-AppxProvisionedPackage -Online -PackageName $prov.PackageName -ErrorAction Stop | Out-Null }
                                catch { Write-Log "Falha ao remover provisionamento de aplicativo específico $($prov.DisplayName): $($_.Exception.Message)" -Type Warning }
                            }
                        }
                    } else { Write-Log "Nenhum provisionamento de aplicativo específico encontrado para '$appDisplayName'." -Type Debug }
                } catch { Write-Log "ERRO (Remove-AppxProvisionedPackage específico) para '$appDisplayName': $($_.Exception.Message)" -Type Error }

                # Tenta desinstalação via Winget
                try {
                    if (Get-Command winget.exe -ErrorAction SilentlyContinue) {
                        $wingetId = switch ($appDisplayName) {
                            "Microsoft Teams" { "Microsoft.Teams" ; "Microsoft.Teams.Classic" }
                            "Outlook"         { "Microsoft.Outlook" }
                            default           { $appDisplayName }
                        }
                        foreach ($id in $wingetId) {
                            Write-Log "Tentando desinstalar '$id' via Winget para '$appDisplayName'..." -Type Verbose
                            if ((Test-ModoSimulacao)) { Write-Log "Modo WhatIf: '$id' seria desinstalado via Winget." -Type Debug; continue }
                            # Zera o código de saída para que $LASTEXITCODE reflita só o winget; -ErrorAction não vale para exe nativo.
                            $global:LASTEXITCODE = 0
                            $wingetResult = & winget.exe uninstall --id $id --exact --silent --disable-interactivity 2>&1
                            $wingetSaida = ($wingetResult | Out-String)
                            if ($LASTEXITCODE -eq 0) {
                                Write-Log "'$id' desinstalado via Winget com sucesso." -Type Success
                            } elseif ($wingetSaida -match 'No installed package|Nenhum pacote instalado|No package found|Nenhum pacote encontrado') {
                                Write-Log "'$id' não encontrado via Winget." -Type Debug
                            } else {
                                Write-Log "Winget falhou (código $LASTEXITCODE) para '$id': $wingetSaida" -Type Warning
                            }
                        }
                    } else { Write-Log "Winget não encontrado. Pulando tentativa de desinstalação via Winget para '$appDisplayName'." -Type Debug }
                } catch { Write-Log "ERRO (Winget específico) para '$appDisplayName': $($_.Exception.Message)" -Type Error }

                # Mensagens Específicas / Manuais para Copilot e Xbox/Gaming
                if ($appDisplayName -eq "Copilot") {
                    Write-Log "A remoção completa do Copilot pode exigir etapas adicionais (registry tweaks), que serão tentadas agora." -Type Info
                    try {
                        $regPath = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
                        if ($PSCmdlet.ShouldProcess($regPath, "desativar botão Copilot")) {
                            Set-ItemProperty -Path $regPath -Name "ShowCopilotButton" -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
                            Write-Log -Message "Botão do Copilot desativado no registro." -Type Success
                        }
                    } catch { Write-Log -Message "Erro ao desativar Copilot no registro: $($_.Exception.Message)" -Type Error }
                }
                if ($appDisplayName -eq "Assistência para Jogos" -or $appDisplayName -eq "Xbox") {
                    Write-Log "A desinstalação de componentes Xbox/Jogos pode afetar outros jogos e funcionalidades. Reinstalações de jogos podem ser necessárias." -Type Warning
                }
            }

            # --- Desabilitar Windows Recall (Lógica de Disable-WindowsRecall) ---
            if ($DisableWindowsRecall) {
                Write-Log "Iniciando desativação do Windows Recall." -Type Info
                try {
                    # Desabilitar Recall (Windows 11 24H2+)
                    $regPathRecall = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\Recall"
                    if (-not (Test-Path $regPathRecall)) { New-Item -Path $regPathRecall -Force -ErrorAction SilentlyContinue | Out-Null }
                    Set-ItemProperty -Path $regPathRecall -Name "Debugger" -Value "cmd.exe /k echo Recall is disabled && exit" -Force -ErrorAction SilentlyContinue

                    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" -Name "RecallEnabled" -Value 0 -Force -ErrorAction SilentlyContinue

                    New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" -ErrorAction SilentlyContinue | Out-Null
                    Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" -Name "DisableRecall" -Value 1 -Force -ErrorAction SilentlyContinue

                    Write-Log "Ajustes de registro para Windows Recall aplicados." -Type Success
                } catch { Write-Log "ERRO durante a desativação do Windows Recall: $($_.Exception.Message)" -Type Error }
                Write-Log "Windows Recall desativado com sucesso." -Type Success
            } # End if $DisableWindowsRecall
            $overallStep++


            # --- SEÇÃO 5: Desativar/Remover Tarefas Agendadas (Lógica unificada de Disable-BloatwareScheduledTasks e Remove-ScheduledTasksAggressive) ---
            if ($RemoveScheduledTasks) {
                Grant-WriteProgress -Activity $activity -Status "Desativando/Removendo tarefas agendadas de bloatware/telemetria..." -PercentComplete (($overallStep / $totalOverallSteps) * 100)
                Write-Log "Removendo tarefas agendadas de bloatware/telemetria (modo agressivo)..." -Type Info
                $tasksToManage = @(
                    "\Microsoft\Windows\Application Experience\ProgramDataUpdater",
                    "\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
                    "\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip",
                    "\Microsoft\Windows\Feedback\Siuf\DmClient",
                    "\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload",
                    "\Microsoft\Windows\Windows Error Reporting\QueueReporting",
                    "\Microsoft\Windows\OneDrive\Standalone Update Task", # Mesmo que OneDrive seja removido, a tarefa pode persistir
                    "\Microsoft\Windows\Feedback\FeedbackUpload",
                    "\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
                    "\Microsoft\Windows\Application Experience\StartupAppTask",
                    "\Microsoft\Windows\Clip\License Validation",
                    "\Microsoft\Windows\HelloFace\FODCleanupTask",
                    "\Microsoft\Windows\Maps\MapsToastTask",
                    "\Microsoft\Windows\Maps\MapsUpdateTask",
                    "\MicrosoftEdgeUpdateTaskCore", # Tarefas de atualização do Edge
                    "\MicrosoftEdgeUpdateTaskUA", # Tarefas de atualização do Edge
                    "\Microsoft\Windows\Customer Experience Improvement Program\KernelCeipTask",
                    "\Microsoft\Windows\InstallService\WakeUpTask" # Outra tarefa comum
                    # Adicione outras tarefas que você queira gerenciar
                )
                foreach ($task in $tasksToManage) {
                    $taskName = $task -replace '^.*\\' # Extrai apenas o nome da tarefa
                    try {
                        if ($PSCmdlet.ShouldProcess("tarefa agendada '$task'", "desativar/remover")) {
                            if (-not (Test-ModoSimulacao)) {
                                # Tenta desativar primeiro (menos destrutivo)
                                $disableResult = schtasks.exe /change /TN $task /DISABLE 2>&1
                                if ($LASTEXITCODE -ne 0 -and $disableResult -notlike "*Task does not exist*") {
                                    Write-Log "Aviso: Falha ao desativar tarefa '$task' (pode não existir ou ter erro): $disableResult" -Type Warning
                                }

                                # Tenta remover
                                $deleteResult = schtasks.exe /delete /TN $task /f 2>&1
                                if ($LASTEXITCODE -ne 0 -and $deleteResult -notlike "*Task does not exist*") {
                                    Write-Log "Aviso: Falha ao remover tarefa '$task' (pode não existir ou ter erro): $deleteResult" -Type Warning
                                } else {
                                    Write-Log "Tarefa '$task' desativada e removida (se existia)." -Type Success
                                }
                            } else {
                                Write-Log "Modo WhatIf: Tarefa '$task' seria desativada e removida." -Type Debug
                            }
                        }
                    } catch {
                        Write-Log "ERRO ao processar tarefa '$task': $($_.Exception.Message)" -Type Error
                    }
                }
                Write-Log "Desativação/remoção de tarefas agendadas concluída." -Type Success
            } # End if $RemoveScheduledTasks
            $overallStep++

            # --- SEÇÃO 6: Remover Pins do Menu Iniciar e Barra de Tarefas (Lógica de Remove-StartAndTaskbarPins) ---
            if ($RemoveStartAndTaskbarPins) {
                Grant-WriteProgress -Activity $activity -Status "Removendo pins do Menu Iniciar e Barra de Tarefas..." -PercentComplete (($overallStep / $totalOverallSteps) * 100)
                Write-Log "Removendo pins do Menu Iniciar e Barra de Tarefas..." -Type Info
                $startLayout = "$env:LOCALAPPDATA\Microsoft\Windows\Shell\LayoutModification.xml"
                if (Test-Path $startLayout) {
                    if (-not (Test-ModoSimulacao)) {
                        Remove-Item $startLayout -Force -ErrorAction SilentlyContinue
                        Write-Log "Arquivo LayoutModification.xml removido." -Type Success
                        Write-Log "Pins removidos (pode ser necessário reiniciar o Explorer para ver as mudanças)." -Type Warning
                    } else {
                        Write-Log "Modo WhatIf: Arquivo LayoutModification.xml seria removido." -Type Debug
                    }
                } else {
                    Write-Log "Arquivo LayoutModification.xml não encontrado. Nenhuma ação necessária." -Type Info
                }
            } # End if $RemoveStartAndTaskbarPins
            $overallStep++ # Fim da última seção para garantir 100% de progresso final

            Write-Log "Processo completo de remoção de bloatware do sistema concluído." -Type Success

        } catch {
            Write-Log "ERRO GERAL crítico durante a remoção de bloatware do sistema: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

#endregion

#region → FUNÇÕES DE INSTALAÇÃO DE APLICATIVOS (AJUSTADAS)

function Get-ScriptSupremoAppsList {
    <#
    .SYNOPSIS
        Lista padrão de apps instaláveis via winget: Apps.json ao lado do
        script se existir, senão a lista embutida.
    .DESCRIPTION
        Fonte única usada por Install-Applications (quando -Apps não é
        informado), Show-AppInstallPicker e o catálogo da GUI
        (Get-GuiActionCatalog, pra gerar os checkboxes por app) — evita
        manter a mesma lista duplicada em vários lugares.
    .OUTPUTS
        Array de apps (@{Name; Id}).
    #>
    [CmdletBinding()]
    param()

    # $PSScriptRoot é vazio em irm | iex; cai para o diretório atual
    $base = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    $appsJson = Join-Path $base "Apps.json"
    $apps = $null
    if (Test-Path $appsJson) {
        try {
            $apps = @(Get-Content $appsJson -Raw -Encoding UTF8 | ConvertFrom-Json)
            Write-Log "Lista de apps carregada de Apps.json ($($apps.Count) apps)." -Type Info
        } catch {
            Write-Log "Apps.json inválido — usando lista embutida. Detalhe: $($_.Exception.Message)" -Type Warning
            $apps = $null
        }
    }
    if (-not $apps) {
        $apps = @(
            @{Name = "7-Zip"; Id = "7zip.7zip"},
            @{Name = "AnyDesk"; Id = "AnyDesk.AnyDesk"},
            @{Name = "Foxit.FoxitReader"; Id =  "Foxit.FoxitReader"},
            @{Name = "Google Chrome"; Id = "Google.Chrome"},
            @{Name = "Google Drive"; Id = "Google.GoogleDrive"},
            @{Name = "CodecGuide.K-LiteCodecPack.Full"; Id = "CodecGuide.K-LiteCodecPack.Full"},
            @{Name = "Microsoft Office"; Id = "Microsoft.Office"},
            @{Name = "Microsoft PowerToys"; Id = "Microsoft.PowerToys"},
            @{Name = "Notepad++"; Id = "Notepad++.Notepad++"},
            @{Name = "VLC Media Player"; Id = "VideoLAN.VLC"}
        )
    }
    return $apps
}

function Show-AppInstallPicker {
    <#
    .SYNOPSIS
        Abre uma janela com checkbox pra escolher quais aplicativos instalar.
    .DESCRIPTION
        Lê a mesma fonte de apps que Install-Applications usaria por padrão
        (Get-ScriptSupremoAppsList: Apps.json ao lado do script, ou a lista
        embutida) e mostra cada um com uma checkbox (todos marcados por
        padrão) — "Marcar todos"/"Desmarcar todos" pra agilizar, "Instalar
        selecionados" confirma e "Cancelar" desiste. Não instala nada — só
        devolve a lista escolhida; quem instala é Install-Applications -Apps <retorno>.
    .OUTPUTS
        Array de apps selecionados (@{Name; Id}), ou $null se cancelado/fechado sem selecionar nada.
    #>
    [CmdletBinding()]
    param()

    Add-Type -AssemblyName PresentationFramework -ErrorAction SilentlyContinue
    Add-Type -AssemblyName PresentationCore      -ErrorAction SilentlyContinue
    Add-Type -AssemblyName WindowsBase           -ErrorAction SilentlyContinue

    $apps = Get-ScriptSupremoAppsList

    try {
        $win = New-Object System.Windows.Window
        $win.Title = "Selecionar aplicativos para instalar"
        $win.Width = 420
        $win.Height = 560
        $win.WindowStartupLocation = 'CenterScreen'
        $win.Topmost = $true
        $win.ResizeMode = 'CanResize'

        $grid = New-Object System.Windows.Controls.Grid
        $rowList = New-Object System.Windows.Controls.RowDefinition
        $rowList.Height = New-Object System.Windows.GridLength(1, [System.Windows.GridUnitType]::Star)
        $rowBtns = New-Object System.Windows.Controls.RowDefinition
        $rowBtns.Height = 'Auto'
        [void]$grid.RowDefinitions.Add($rowList)
        [void]$grid.RowDefinitions.Add($rowBtns)

        $scroll = New-Object System.Windows.Controls.ScrollViewer
        $scroll.VerticalScrollBarVisibility = 'Auto'
        $panel = New-Object System.Windows.Controls.StackPanel
        $panel.Margin = '12'
        $scroll.Content = $panel
        [System.Windows.Controls.Grid]::SetRow($scroll, 0)
        [void]$grid.Children.Add($scroll)

        $checks = @()
        foreach ($app in $apps) {
            $cb = New-Object System.Windows.Controls.CheckBox
            $cb.Content = "$($app.Name)  ($($app.Id))"
            $cb.IsChecked = $true
            $cb.Margin = '0,4,0,4'
            $cb.Tag = $app
            [void]$panel.Children.Add($cb)
            $checks += $cb
        }

        $pnlBtns = New-Object System.Windows.Controls.StackPanel
        $pnlBtns.Orientation = 'Horizontal'
        $pnlBtns.HorizontalAlignment = 'Right'
        $pnlBtns.Margin = '12'
        [System.Windows.Controls.Grid]::SetRow($pnlBtns, 1)

        $btnTodos = New-Object System.Windows.Controls.Button
        $btnTodos.Content = 'Marcar todos'
        $btnTodos.Margin = '0,0,8,0'
        $btnTodos.Padding = '8,4'
        $btnTodos.Add_Click({ foreach ($c in $checks) { $c.IsChecked = $true } }.GetNewClosure())

        $btnNenhum = New-Object System.Windows.Controls.Button
        $btnNenhum.Content = 'Desmarcar todos'
        $btnNenhum.Margin = '0,0,8,0'
        $btnNenhum.Padding = '8,4'
        $btnNenhum.Add_Click({ foreach ($c in $checks) { $c.IsChecked = $false } }.GetNewClosure())

        $btnInstalar = New-Object System.Windows.Controls.Button
        $btnInstalar.Content = 'Instalar selecionados'
        $btnInstalar.Margin = '0,0,8,0'
        $btnInstalar.Padding = '8,4'
        $btnInstalar.IsDefault = $true
        $btnInstalar.Add_Click({ $win.DialogResult = $true; $win.Close() }.GetNewClosure())

        $btnCancelar = New-Object System.Windows.Controls.Button
        $btnCancelar.Content = 'Cancelar'
        $btnCancelar.Padding = '8,4'
        $btnCancelar.IsCancel = $true
        $btnCancelar.Add_Click({ $win.DialogResult = $false; $win.Close() }.GetNewClosure())

        [void]$pnlBtns.Children.Add($btnTodos)
        [void]$pnlBtns.Children.Add($btnNenhum)
        [void]$pnlBtns.Children.Add($btnInstalar)
        [void]$pnlBtns.Children.Add($btnCancelar)
        [void]$grid.Children.Add($pnlBtns)

        $win.Content = $grid

        $resultado = $win.ShowDialog()
        if ($resultado -ne $true) { return $null }

        return @($checks | Where-Object { $_.IsChecked } | ForEach-Object { $_.Tag })
    } catch {
        Write-Log "ERRO ao abrir o seletor de aplicativos: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
        return $null
    }
}

function Install-Applications {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param(
        # Lista opcional de apps pra instalar (cada item com Name/Id), vinda do
        # seletor com checkbox (Show-AppInstallPicker). Sem isso, mantém o comportamento
        # original: carrega Apps.json (se existir) ou a lista embutida padrão, e instala tudo.
        [object[]]$Apps = $null
            )
    Write-Log "Iniciando instalação de aplicativos..." -Type Info
    $activity = "Instalação de Aplicativos via Winget"

    if ($PSCmdlet.ShouldProcess("aplicativos", "instalar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Verificando instalação do Winget..." -PercentComplete 5
            if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
                Write-Log "Winget não está instalado. Pulando instalação de aplicativos." -Type Error
                Write-Log "Por favor, instale o Winget manualmente ou via Microsoft Store para usar esta função." -Type Info
                return
            }
            Write-Log "Winget encontrado. Prosseguindo com a instalação." -Type Success

            if ($Apps) {
                $apps = @($Apps)
                Write-Log "Lista de apps recebida via parâmetro -Apps ($($apps.Count) app(s) selecionado(s))." -Type Info
            } else {
                # Lista de apps externalizável: usa Apps.json ao lado do script se existir,
                # senão cai no padrão embutido (Get-ScriptSupremoAppsList).
                $apps = Get-ScriptSupremoAppsList
            }
            $totalApps = $apps.Count
            $installedCount = 0

            foreach ($app in $apps) {
                $installedCount++
                $percentComplete = (($installedCount / $totalApps) * 100)
                $statusMessage = "Instalando $($app.Name)..."

                Grant-WriteProgress -Activity $activity -Status "$statusMessage App: $($app.Name) (ID: $($app.Id))" -PercentComplete $percentComplete

                try {
                    Write-Log "Tentando instalar $($app.Name) (ID: $($app.Id))..." -Type Info
                    if (-not (Test-ModoSimulacao)) {
                        # A Winget pode retornar um exit code diferente de 0 mesmo em caso de sucesso (ex: se o app já está instalado)
                        # Redirecionar stderr para stdout para capturar todas as mensagens
                        $installResult = (winget install --id $app.Id -e --accept-package-agreements --accept-source-agreements 2>&1)
                        
                        # Verificar o $LASTEXITCODE para sucesso (0) ou falha. 
                        # Muitos instaladores Winget retornam 0 mesmo se o software já estiver instalado ou se não houve alteração.
                        if ($LASTEXITCODE -eq 0) {
                            Write-Log "$($app.Name) instalado ou já presente com sucesso." -Type Success
                        } else {
                            # Tentar identificar se o erro é 'já instalado' ou um erro real
                            if ($installResult -like "*already installed*" -or $installResult -like "*already exists*") {
                                Write-Log "$($app.Name) já está instalado. Pulando." -Type Info
                            } else {
                                Write-Log "Falha ao instalar $($app.Name): Winget retornou erro. Detalhes: $($installResult | Out-String)" -Type Error
                            }
                        }
                    } else {
                        Write-Log "Modo WhatIf: $($app.Name) (ID: $($app.Id)) seria instalado." -Type Debug
                    }
                } catch {
                    Write-Log "ERRO inesperado ao tentar instalar $($app.Name): $($_.Exception.Message)" -Type Error
                    Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
                }
            }
            Write-Log "Instalação de aplicativos concluída." -Type Success

        } catch {
            Write-Log "ERRO GERAL durante a instalação de aplicativos: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Repair-SnippingTool {
    <#
    .SYNOPSIS
        Repara a Ferramenta de Captura/Recorte nativa do Windows (Snipping Tool /
        Snip & Sketch) quando ela não abre, não responde ao PrtScn ou está corrompida.
    .DESCRIPTION
        Cobre as três causas mais comuns de "print nativo não funciona":
        1) Atalho PrtScn desviado do recorte de tela (tecla desabilitada nas Configurações);
        2) Pacote AppX da Ferramenta de Captura corrompido — reregistra via Get-AppxPackage;
        3) Como último recurso, reinstala o pacote (Microsoft.ScreenSketch) via winget.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    Write-Log "Iniciando reparo da Ferramenta de Captura nativa..." -Type Info
    $activity = "Reparo da Ferramenta de Captura"

    if (-not $PSCmdlet.ShouldProcess("Ferramenta de Captura (Snipping Tool)", "reparar")) { return }

    try {
        # --- 1) Garantir que a tecla PrtScn está mapeada pro recorte de tela ---
        Grant-WriteProgress -Activity $activity -Status "Verificando atalho do Print Screen..." -PercentComplete 15
        $chaveAtalho = 'HKCU:\Control Panel\Keyboard'
        if (-not (Test-ModoSimulacao)) {
            if (-not (Test-Path $chaveAtalho)) { New-Item -Path $chaveAtalho -Force | Out-Null }
            Set-ItemProperty -Path $chaveAtalho -Name 'PrintScreenKeyForSnippingEnabled' -Value 1 -Type DWord -Force -ErrorAction Stop
            Write-Log "Atalho Print Screen reativado para abrir o recorte de tela." -Type Success
        } else {
            Write-Log "Modo WhatIf: atalho Print Screen seria reativado (PrintScreenKeyForSnippingEnabled=1)." -Type Debug
        }

        # --- 2) Reregistrar o pacote AppX da Ferramenta de Captura (corrige a maioria dos casos
        #        de 'abre e fecha sozinho' ou 'não responde') ---
        Grant-WriteProgress -Activity $activity -Status "Reregistrando o pacote da Ferramenta de Captura..." -PercentComplete 45
        $pacote = Get-AppxPackage -Name 'Microsoft.ScreenSketch' -ErrorAction SilentlyContinue
        if ($pacote) {
            if (-not (Test-ModoSimulacao)) {
                try {
                    $manifesto = Join-Path $pacote.InstallLocation 'AppXManifest.xml'
                    Add-AppxPackage -DisableDevelopmentMode -Register $manifesto -ErrorAction Stop
                    Write-Log "Pacote Microsoft.ScreenSketch reregistrado." -Type Success
                } catch {
                    Write-Log "Falha ao reregistrar Microsoft.ScreenSketch: $($_.Exception.Message)" -Type Warning
                }
            } else {
                Write-Log "Modo WhatIf: Microsoft.ScreenSketch seria reregistrado." -Type Debug
            }
        } else {
            Write-Log "Pacote Microsoft.ScreenSketch não encontrado (removido ou versão antiga do Windows)." -Type Warning
        }

        # --- 3) Último recurso: reinstalar via winget, se disponível ---
        Grant-WriteProgress -Activity $activity -Status "Garantindo instalação via winget..." -PercentComplete 75
        if (Get-Command winget -ErrorAction SilentlyContinue) {
            if (-not (Test-ModoSimulacao)) {
                $resultado = (winget install --id 9MZ95KL8MR0L -e --accept-package-agreements --accept-source-agreements --source msstore 2>&1)
                if ($LASTEXITCODE -eq 0 -or $resultado -like "*already installed*" -or $resultado -like "*No available upgrade*") {
                    Write-Log "Ferramenta de Captura confirmada/reinstalada via winget (Microsoft Store)." -Type Success
                } else {
                    Write-Log "winget não conseguiu confirmar a instalação via Store. Detalhes: $($resultado | Out-String)" -Type Warning
                }
            } else {
                Write-Log "Modo WhatIf: Ferramenta de Captura seria reinstalada via winget (Microsoft Store)." -Type Debug
            }
        } else {
            Write-Log "Winget não encontrado — pulando reinstalação via Microsoft Store." -Type Warning
        }

        Write-Log "Reparo da Ferramenta de Captura concluído. Pode ser necessário fazer logoff/login para valer o atalho." -Type Success
    } catch {
        Write-Log "ERRO ao reparar a Ferramenta de Captura: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
        Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
    } finally {
        Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
    }
}

function Install-Lightshot {
    <#
    .SYNOPSIS
        Instala (ou atualiza para) a última versão do Lightshot via winget.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    Write-Log "Instalando Lightshot (última versão via winget)..." -Type Info
    $activity = "Instalação do Lightshot"

    if (-not $PSCmdlet.ShouldProcess("Lightshot", "instalar/atualizar")) { return }

    try {
        Grant-WriteProgress -Activity $activity -Status "Verificando Winget..." -PercentComplete 20
        if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
            Write-Log "Winget não está instalado. Não é possível instalar o Lightshot." -Type Error
            return
        }

        Grant-WriteProgress -Activity $activity -Status "Instalando Skillbrains.Lightshot..." -PercentComplete 60
        if (-not (Test-ModoSimulacao)) {
            $resultado = (winget install --id Skillbrains.Lightshot -e --accept-package-agreements --accept-source-agreements 2>&1)
            if ($LASTEXITCODE -eq 0) {
                Write-Log "Lightshot instalado (ou já estava na última versão)." -Type Success
            } elseif ($resultado -like "*already installed*" -or $resultado -like "*No available upgrade*" -or $resultado -like "*already exists*") {
                Write-Log "Lightshot já está instalado e atualizado." -Type Info
            } else {
                Write-Log "Falha ao instalar Lightshot: $($resultado | Out-String)" -Type Error
            }
        } else {
            Write-Log "Modo WhatIf: Lightshot (Skillbrains.Lightshot) seria instalado via winget." -Type Debug
        }
    } catch {
        Write-Log "ERRO ao instalar o Lightshot: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
        Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
    } finally {
        Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
    }
}

function Invoke-ScreenshotToolFix {
    <#
    .SYNOPSIS
        Orquestrador: repara a Ferramenta de Captura nativa e instala o Lightshot
        em sequência — resolve o pedido comum de "print não funciona, instala o Lightshot".
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    if (-not $PSCmdlet.ShouldProcess("ferramentas de captura de tela", "reparar nativa + instalar Lightshot")) { return }

    try { Repair-SnippingTool -ErrorAction Stop -WhatIf:(Test-ModoSimulacao) } catch { Write-Log "ERRO: Falha em Repair-SnippingTool: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error }
    try { Install-Lightshot -ErrorAction Stop -WhatIf:(Test-ModoSimulacao) } catch { Write-Log "ERRO: Falha em Install-Lightshot: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error }
}

function Update-PowerShell {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Iniciando instalação/atualização do PowerShell..." -Type Info
    $activity = "Atualização do PowerShell"

    if ($PSCmdlet.ShouldProcess("PowerShell", "instalar/atualizar via winget")) {
        try {
            if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
                Write-Log "winget não encontrado. Instale o App Installer (Microsoft Store) e tente novamente." -Type Error
                return
            }
            Grant-WriteProgress -Activity $activity -Status "Instalando via winget..." -PercentComplete 50
            & winget install --id Microsoft.PowerShell --exact --source winget --silent --accept-package-agreements --accept-source-agreements
            $codigo = $LASTEXITCODE
            if ($codigo -eq 0) {
                Write-Log "PowerShell instalado/atualizado com sucesso (verifique a versão após a conclusão)." -Type Success
            } elseif ($codigo -eq -1978335189) {
                # 0x8A15002B: nenhuma atualização aplicável / já instalado
                Write-Log "PowerShell já está instalado e atualizado." -Type Success
            } else {
                Write-Log "winget terminou com código $codigo. PowerShell NÃO foi instalado/atualizado." -Type Error
            }
        } catch {
            Write-Log "ERRO durante a instalação/atualização do PowerShell: $($_.Exception.Message)" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Get-PerfilSupremoTexto {
    <#
    .SYNOPSIS
        Devolve um trecho do texto do perfil PowerShell entregue por Install-PowerShellProfile.
    .DESCRIPTION
        O texto dos here-strings é conteúdo entregue às máquinas, não código deste script:
        não reformatar nem "limpar" (cada byte vai para o arquivo do perfil).
        Basico  = perfil completo do modo Básico.
        NucleoA = cabeçalho do modo Aprimorado (antes das funções-base).
        NucleoB = restante do núcleo do modo Aprimorado (antes dos power-ups).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][ValidateSet('Basico', 'NucleoA', 'NucleoB')][string]$Parte)

    switch ($Parte) {
        'Basico' { @'
###############################################
#          ⚡ PERFIL POWERHELL UNIFICADO 100%  #
#          Código completo, funções e aliases #
###############################################
# Reorganizado em 2026-08-03. Nenhuma lógica foi removida, renomeada ou alterada
# nesta reorganização — apenas reordenação em seções, categorização e comentários.
# Itens problemáticos encontrados (duplicatas, aliases quebrados, stubs vazios)
# foram sinalizados com "⚠️" e preservados como estavam. Ver PROFILE_INDEX.md.
# Backup do arquivo original: Microsoft.PowerShell_profile.BACKUP-20260803.ps1

# ============================================================================
# [CONFIGURAÇÃO INICIAL]
# ============================================================================

$Global:ProfileSilentLoad = $true

if (-not (Get-Variable -Name WhatIf -Scope Global -ErrorAction SilentlyContinue)) {
    $Global:WhatIf = $false
}

$Global:CustomAliases = @()
$Global:CustomFunctions = [ordered]@{}

$Global:LogPath = Join-Path $env:LOCALAPPDATA "PowerShell-Logs"
if (-not (Test-Path $Global:LogPath)) {
    New-Item -ItemType Directory -Path $Global:LogPath -Force | Out-Null
}
$Global:LogFile = Join-Path $Global:LogPath "activity-log.txt"

# ⚠️ Register-CustomAlias existe mas não é usada por nenhum alias do profile —
# todos os aliases abaixo são criados com Set-Alias direto, então $Global:CustomAliases
# nunca é populada (o que deixa Show-ProfileHelp / Show-AliasHelp sempre "vazios").
function Register-CustomAlias {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Command
    )
    try {
        Set-Alias -Name $Name -Value $Command -ErrorAction Stop
        $Global:CustomAliases += @{ Name = $Name; Command = $Command }
    }
    catch {
        Write-Warning "[Alias] Falhou ao criar '$Name' → '$Command' : $($_.Exception.Message)"
    }
}

# ============================================================================
# [FUNÇÕES DE PRODUTIVIDADE]
# ============================================================================

# --- Log, Progresso e Tratamento de Erros (ordem alfabética) ---

function Confirm-User {
    param([Parameter(Mandatory=$true)][string]$Question)
    $answer = Read-Host "$Question (s/n)"
    return ($answer -eq "s" -or $answer -eq "S")
}

function Grant-WriteProgress {
    param(
        [Parameter(Mandatory=$true)][string]$Activity,
        [Parameter(Mandatory=$true)][string]$Status,
        [Parameter(Mandatory=$true)][int]$PercentComplete
    )
    try {
        Write-Progress -Activity $Activity -Status $Status -PercentComplete $PercentComplete
    } catch {
        Write-Log "Erro ao exibir Write-Progress: $($_.Exception.Message)" -Type Error
    }
}

function Protect-Action {
    param([Parameter(Mandatory=$true)][ScriptBlock]$Action, [string]$Description = "Ação Desconhecida")
    try {
        & $Action
        Write-Log "$Description executada com sucesso." -Type Success
    } catch {
        $err = Update-SystemErrorMessage $_.Exception.Message
        Write-Log "Erro em ${Description}: $err" -Type Error
    }
}

function Require-Admin {
    if (-not (Test-IsAdmin)) {
        Write-Log "Este comando exige privilégios de Administrador. Abortando." -Type Error
        throw "Permissão insuficiente."
    }
}

function Test-IsAdmin {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal   = New-Object Security.Principal.WindowsPrincipal($currentUser)
    return $principal.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
}

function Update-SystemErrorMessage {
    param(
        [Parameter(Mandatory=$true)][string]$Message
    )
    if ($Message -match "Access is denied") {
        return "Acesso negado — Execute como Administrador."
    }
    elseif ($Message -match "The process cannot access the file") {
        return "O arquivo está em uso — feche programas que possam estar bloqueando."
    }
    elseif ($Message -match "not recognized as the name of a cmdlet") {
        return "Comando não encontrado — módulo ausente ou não carregado."
    }
    else { return $Message }
}

function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet("Info","Warning","Error","Success","Debug")]
        [string]$Type = "Info"
    )
    if ($Global:ProfileSilentLoad) { return }
    $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    Write-Host "[$timestamp] [$Type] $Message"
}

# --- Limpeza e Otimização do Sistema (ordem alfabética) ---

function Clear-DeepSystemCleanup {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Limpando arquivos de logs do sistema..." -Type Info
    $paths = @(
        "$env:SystemRoot\Logs\CBS\*.log",
        "$env:SystemRoot\Logs\DISM\*.log",
        "$env:SystemRoot\Minidump\*.dmp",
        "$env:SystemRoot\Memory.dmp"
    )
    foreach ($path in $paths) {
        if (Test-Path $path) {
            if (-not $WhatIf) {
                Remove-Item $path -Force -Recurse -ErrorAction SilentlyContinue
            } else {
                Write-Log "Modo WhatIf: $path seria limpo." -Type Debug
            }
        }
    }
    Write-Log "Limpeza profunda concluída." -Type Success
}

function Clear-Prefetch {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Limpando Prefetch..." -Type Info
    if (Test-Path "$env:SystemRoot\Prefetch") {
        if (-not $WhatIf) {
            Remove-Item "$env:SystemRoot\Prefetch\*" -Force -Recurse -ErrorAction SilentlyContinue
        } else {
            Write-Log "Modo WhatIf: Prefetch seria limpo." -Type Debug
        }
    }
    Write-Log "Prefetch limpo." -Type Success
}

function Clear-PrintSpooler {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Limpando spooler de impressão..." -Type Info
    if (-not $WhatIf) {
        Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue
        Remove-Item "$env:SystemRoot\System32\spool\PRINTERS\*" -Force -Recurse -ErrorAction SilentlyContinue
        Start-Service -Name Spooler -ErrorAction SilentlyContinue
    } else {
        Write-Log "Modo WhatIf: Spooler seria limpo." -Type Debug
    }
    Write-Log "Spooler limpo." -Type Success
}

function Clear-TemporaryFiles {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Iniciando limpeza de arquivos temporários..." -Type Info
    $tempPaths = @("$env:TEMP\*", "$env:SystemRoot\Temp\*")
    foreach ($path in $tempPaths) {
        if (Test-Path $path) {
            if (-not $WhatIf) {
                Remove-Item $path -Recurse -Force -ErrorAction SilentlyContinue
            } else {
                Write-Log "Modo WhatIf: Itens em $path seriam removidos." -Type Debug
            }
        }
    }
    Write-Log "Limpeza de arquivos temporários concluída." -Type Success
}

function Clear-WUCache {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Iniciando limpeza de cache do Windows Update..." -Type Info
    if (-not $WhatIf) {
        Stop-Service wuauserv -Force -ErrorAction SilentlyContinue
        Remove-Item "$env:SystemRoot\SoftwareDistribution\Download\*" -Recurse -Force -ErrorAction SilentlyContinue
        Start-Service wuauserv -ErrorAction SilentlyContinue
    } else {
        Write-Log "Modo WhatIf: Cache do Windows Update seria limpo." -Type Debug
    }
    Write-Log "Cache do Windows Update limpo." -Type Success
}

function Clear-WinSxS {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Executando limpeza de componentes (WinSxS)..." -Type Info
    if (-not $WhatIf) {
        Dism.exe /online /Cleanup-Image /StartComponentCleanup /ResetBase | Out-Null
    } else {
        Write-Log "Modo WhatIf: DISM seria executado para limpar WinSxS." -Type Debug
    }
    Write-Log "WinSxS limpo." -Type Success
}

function Grant-Cleanup {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Executando todas as rotinas de limpeza..." -Type Info
    Clear-ARP -WhatIf:$WhatIf
    Clear-DNS -WhatIf:$WhatIf
    Clear-Prefetch -WhatIf:$WhatIf
    Clear-PrintSpooler -WhatIf:$WhatIf
    Clear-TemporaryFiles -WhatIf:$WhatIf
    Clear-WUCache -WhatIf:$WhatIf
    Clear-WinSxS -WhatIf:$WhatIf
    Clear-DeepSystemCleanup -WhatIf:$WhatIf
    Remove-WindowsOld -WhatIf:$WhatIf
    New-ChkDsk -WhatIf:$WhatIf
    Optimize-Volumes -WhatIf:$WhatIf
    Write-Log "Limpeza completa finalizada." -Type Success
}

function New-ChkDsk {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Agendando chkdsk no próximo boot..." -Type Info
    if (-not $WhatIf) {
        chkdsk $env:SystemDrive /f /r /x
    } else {
        Write-Log "Modo WhatIf: chkdsk seria agendado." -Type Debug
    }
}

function Optimize-Volumes {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Iniciando otimização dos volumes..." -Type Info
    $volumes = Get-Volume | Where-Object { $_.DriveType -eq 'Fixed' -and $_.DriveLetter }
    foreach ($vol in $volumes) {
        if (-not $WhatIf) {
            Optimize-Volume -DriveLetter $vol.DriveLetter -Defrag -ErrorAction SilentlyContinue
        } else {
            Write-Log "Modo WhatIf: Volume $($vol.DriveLetter): seria otimizado." -Type Debug
        }
    }
    Write-Log "Otimização de volumes concluída." -Type Success
}

function Remove-WindowsOld {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    $path = "$env:SystemDrive\Windows.old"
    if (Test-Path $path) {
        Write-Log "Removendo $path ..." -Type Info
        if (-not $WhatIf) {
            Remove-Item $path -Recurse -Force -ErrorAction SilentlyContinue
        } else {
            Write-Log "Modo WhatIf: Windows.old seria removido." -Type Debug
        }
    } else {
        Write-Log "Windows.old não encontrado." -Type Info
    }
}

# --- Rede (ordem alfabética) ---

function Clear-ARP {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Limpando cache ARP..." -Type Info
    if (-not $WhatIf) {
        netsh interface ip delete arpcache | Out-Null
    } else {
        Write-Log "Modo WhatIf: Cache ARP seria limpo." -Type Debug
    }
    Write-Log "Cache ARP limpo." -Type Success
}

function Clear-DNS {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Limpando cache DNS..." -Type Info
    if (-not $WhatIf) {
        ipconfig /flushdns | Out-Null
    } else {
        Write-Log "Modo WhatIf: Cache DNS seria limpo." -Type Debug
    }
    Write-Log "Cache DNS limpo." -Type Success
}

function Disable-IPv6 {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Desabilitando IPv6..." -Type Info
    if (-not $WhatIf) {
        Disable-NetAdapterBinding -Name "*" -ComponentID ms_tcpip6 -Confirm:$false -ErrorAction SilentlyContinue
        Write-Log "IPv6 desabilitado." -Type Success
    } else {
        Write-Log "Modo WhatIf: IPv6 seria desabilitado." -Type Debug
    }
}

# ⚠️ Nomes de interface fixos ("Ethernet"/"Wi-Fi") — falha silenciosamente se a interface
# real tiver outro nome. Além disso, o DNS do Google só é aplicado na Ethernet e o da
# Cloudflare só no Wi-Fi (não os dois em ambas), apesar do nome da função sugerir escolha única.
function Set-DnsGoogleCloudflare {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Configurando DNS Google e Cloudflare..." -Type Info
    if (-not $WhatIf) {
        Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses ("8.8.8.8","8.8.4.4")
        Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ServerAddresses ("1.1.1.1","1.0.0.1")
        Write-Log "DNS configurado." -Type Success
    } else {
        Write-Log "Modo WhatIf: Configuração DNS seria aplicada." -Type Debug
    }
}

# --- Utilidades Gerais (ordem alfabética) ---

function flushdns {
    Clear-DNS
}

function Get-Log {
    Write-Log "Exibindo logs..." -Type Info
    if (Test-Path $Global:LogFile) {
        Get-Content $Global:LogFile -Tail 50
    } else {
        Write-Log "Arquivo de log não encontrado." -Type Warning
    }
}

function Restart-Explorer {
    Write-Log "Reiniciando Explorer..." -Type Info
    Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
    Start-Process explorer.exe
    Write-Log "Explorer reiniciado." -Type Success
}

function sysinfo {
    Write-Log "Exibindo informações do sistema..." -Type Info
    Get-ComputerInfo
}

# ============================================================================
# [ALIASES]
# ============================================================================
# Lista única em ordem alfabética. Comentário à direita = categoria original / observações.

Set-Alias ah           Show-AliasHelp                                                              # Helpers
Set-Alias arpcache      Clear-ARP                                                                   # Rede
Set-Alias chkdskfix     New-ChkDsk                                                                  # Limpeza
Set-Alias clean         Clear-TemporaryFiles                                                        # Limpeza
Set-Alias deepclean     Clear-DeepSystemCleanup                                                     # Limpeza
Set-Alias dipv6         Disable-IPv6                                                                # Rede
Set-Alias dnsfix        Clear-DNS                                                                   # Rede
Set-Alias ep            Edit-Profile                                                                # Helpers
Set-Alias flush         flushdns                                                                    # Utilidades
Set-Alias google-dns    Set-DnsGoogleCloudflare                                                     # Rede
Set-Alias pfclean       Clear-Prefetch                                                              # Limpeza
Set-Alias ph            Show-ProfileHelp                                                            # Helpers
Set-Alias rexplorer     Restart-Explorer                                                            # Utilidades
Set-Alias rh            reload-profile                                                              # Helpers
Set-Alias spoolfix      Clear-PrintSpooler                                                          # Limpeza
Set-Alias sys           sysinfo                                                                     # Utilidades
Set-Alias tempclean     Clear-TemporaryFiles                                                        # Limpeza
Set-Alias volsopt       Optimize-Volumes                                                            # Limpeza
Set-Alias winsxs        Clear-WinSxS                                                                # Limpeza
Set-Alias wuclean       Clear-WUCache                                                               # Limpeza
Set-Alias cleanup       Grant-Cleanup                                                               # Limpeza

# ============================================================================
# [HELPERS]
# ============================================================================

function Edit-Profile {
    notepad $PROFILE
}

# --- Manifesto usado por Get-Profile-Help: nome -> {Categoria, Descrição} ---
# Único lugar a atualizar ao adicionar/remover algo do profile. Tipo e Alvo são
# descobertos automaticamente em tempo real (Get-Command / Get-Variable), então
# nunca ficam desatualizados.
$Global:ProfileCategoryMap = @{
    # ConfiguracaoInicial
    'ProfileSilentLoad'      = @{ Categoria = 'ConfiguracaoInicial'; Descricao = 'Controla se Write-Log imprime mensagens durante o carregamento do profile' }
    'WhatIf'                 = @{ Categoria = 'ConfiguracaoInicial'; Descricao = 'Flag global: simula (WhatIf) as funções de limpeza/otimização sem executar de fato' }
    'CustomAliases'          = @{ Categoria = 'ConfiguracaoInicial'; Descricao = '⚠️ Deveria rastrear aliases registrados via Register-CustomAlias, mas fica sempre vazio' }
    'CustomFunctions'        = @{ Categoria = 'ConfiguracaoInicial'; Descricao = '⚠️ Reservado para rastrear funções customizadas, mas nunca é populado' }
    'LogPath'                = @{ Categoria = 'ConfiguracaoInicial'; Descricao = 'Pasta onde o log de atividades do profile é gravado' }
    'LogFile'                = @{ Categoria = 'ConfiguracaoInicial'; Descricao = 'Caminho completo do arquivo de log de atividades' }
    'Register-CustomAlias'   = @{ Categoria = 'ConfiguracaoInicial'; Descricao = '⚠️ Não é chamada por nenhum alias do profile hoje; todos usam Set-Alias direto' }

    # LogTratamento
    'Confirm-User'             = @{ Categoria = 'LogTratamento'; Descricao = 'Pergunta s/n ao usuário e retorna booleano' }
    'Grant-WriteProgress'      = @{ Categoria = 'LogTratamento'; Descricao = 'Wrapper de Write-Progress com tratamento de erro' }
    'Protect-Action'           = @{ Categoria = 'LogTratamento'; Descricao = 'Executa um ScriptBlock dentro de try/catch com log automático' }
    'Require-Admin'            = @{ Categoria = 'LogTratamento'; Descricao = 'Lança exceção se a sessão não estiver rodando como Administrador' }
    'Test-IsAdmin'             = @{ Categoria = 'LogTratamento'; Descricao = 'Retorna $true se a sessão atual é Administrador' }
    'Update-SystemErrorMessage'= @{ Categoria = 'LogTratamento'; Descricao = 'Traduz mensagens de erro comuns do Windows para português' }
    'Write-Log'                = @{ Categoria = 'LogTratamento'; Descricao = 'Função central de log; respeita $Global:ProfileSilentLoad' }

    # Limpeza
    'Clear-DeepSystemCleanup' = @{ Categoria = 'Limpeza'; Descricao = 'Remove logs do CBS/DISM, minidumps e memory.dmp' }
    'Clear-Prefetch'          = @{ Categoria = 'Limpeza'; Descricao = 'Limpa a pasta Prefetch do Windows' }
    'Clear-PrintSpooler'      = @{ Categoria = 'Limpeza'; Descricao = 'Reinicia o serviço Spooler e limpa a fila de impressão' }
    'Clear-TemporaryFiles'    = @{ Categoria = 'Limpeza'; Descricao = 'Limpa %TEMP% e o Temp do Windows' }
    'Clear-WUCache'           = @{ Categoria = 'Limpeza'; Descricao = 'Limpa o cache de download do Windows Update' }
    'Clear-WinSxS'            = @{ Categoria = 'Limpeza'; Descricao = 'Executa DISM /StartComponentCleanup /ResetBase' }
    'Grant-Cleanup'           = @{ Categoria = 'Limpeza'; Descricao = 'Orquestra todas as rotinas de limpeza (rede + sistema) em sequência' }
    'New-ChkDsk'              = @{ Categoria = 'Limpeza'; Descricao = 'Agenda chkdsk /f /r /x no próximo boot' }
    'Optimize-Volumes'        = @{ Categoria = 'Limpeza'; Descricao = 'Executa Optimize-Volume -Defrag em todos os volumes fixos' }
    'Remove-WindowsOld'       = @{ Categoria = 'Limpeza'; Descricao = 'Remove a pasta Windows.old, se existir' }

    # Rede
    'Clear-ARP'                    = @{ Categoria = 'Rede'; Descricao = 'Limpa o cache ARP (netsh interface ip delete arpcache)' }
    'Clear-DNS'                    = @{ Categoria = 'Rede'; Descricao = 'Limpa o cache DNS (ipconfig /flushdns)' }
    'Disable-IPv6'                 = @{ Categoria = 'Rede'; Descricao = 'Desabilita o binding IPv6 em todos os adaptadores' }
    'Set-DnsGoogleCloudflare'      = @{ Categoria = 'Rede'; Descricao = '⚠️ Nomes de interface fixos (Ethernet/Wi-Fi); Google só na Ethernet, Cloudflare só no Wi-Fi' }

    # Utilidades
    'flushdns'          = @{ Categoria = 'Utilidades'; Descricao = 'Atalho que chama Clear-DNS' }
    'Get-Log'            = @{ Categoria = 'Utilidades'; Descricao = 'Mostra as últimas 50 linhas do log de atividades' }
    'Restart-Explorer'   = @{ Categoria = 'Utilidades'; Descricao = 'Mata e reinicia o processo explorer.exe' }
    'sysinfo'            = @{ Categoria = 'Utilidades'; Descricao = 'Executa Get-ComputerInfo' }

    # Helpers
    'Edit-Profile'      = @{ Categoria = 'Helpers'; Descricao = 'Abre $PROFILE no notepad' }
    'Get-Profile-Help'  = @{ Categoria = 'Helpers'; Descricao = 'Este comando: lista/filtra/busca tudo o que está definido no profile' }
    'reload-profile'    = @{ Categoria = 'Helpers'; Descricao = 'Recarrega o $PROFILE na sessão atual (dot-source)' }
    'Show-AliasHelp'    = @{ Categoria = 'Helpers'; Descricao = '⚠️ Mostra $Global:CustomAliases, que fica sempre vazio (ver Register-CustomAlias)' }
    'Show-ProfileHelp'  = @{ Categoria = 'Helpers'; Descricao = '⚠️ Mostra $Global:CustomFunctions/$Global:CustomAliases, que ficam sempre vazios' }

    # Aliases (alvo já documentado no comentário de cada Set-Alias, acima)
    'ah'          = @{ Categoria = 'Helpers';    Descricao = 'Alias de Show-AliasHelp' }
    'arpcache'    = @{ Categoria = 'Rede';       Descricao = 'Alias de Clear-ARP' }
    'chkdskfix'   = @{ Categoria = 'Limpeza';    Descricao = 'Alias de New-ChkDsk' }
    'clean'       = @{ Categoria = 'Limpeza';    Descricao = 'Alias de Clear-TemporaryFiles' }
    'cleanup'     = @{ Categoria = 'Limpeza';    Descricao = 'Alias de Grant-Cleanup (roda todas as limpezas)' }
    'deepclean'   = @{ Categoria = 'Limpeza';    Descricao = 'Alias de Clear-DeepSystemCleanup' }
    'dipv6'       = @{ Categoria = 'Rede';       Descricao = 'Alias de Disable-IPv6' }
    'dnsfix'      = @{ Categoria = 'Rede';       Descricao = 'Alias de Clear-DNS' }
    'ep'          = @{ Categoria = 'Helpers';    Descricao = 'Alias de Edit-Profile' }
    'flush'       = @{ Categoria = 'Utilidades'; Descricao = 'Alias de flushdns' }
    'google-dns'  = @{ Categoria = 'Rede';       Descricao = 'Alias de Set-DnsGoogleCloudflare' }
    'pfclean'     = @{ Categoria = 'Limpeza';    Descricao = 'Alias de Clear-Prefetch' }
    'ph'          = @{ Categoria = 'Helpers';    Descricao = 'Alias de Show-ProfileHelp' }
    'rexplorer'   = @{ Categoria = 'Utilidades'; Descricao = 'Alias de Restart-Explorer' }
    'rh'          = @{ Categoria = 'Helpers';    Descricao = 'Alias de reload-profile' }
    'spoolfix'    = @{ Categoria = 'Limpeza';    Descricao = 'Alias de Clear-PrintSpooler' }
    'sys'         = @{ Categoria = 'Utilidades'; Descricao = 'Alias de sysinfo' }
    'tempclean'   = @{ Categoria = 'Limpeza';    Descricao = 'Alias de Clear-TemporaryFiles' }
    'volsopt'     = @{ Categoria = 'Limpeza';    Descricao = 'Alias de Optimize-Volumes' }
    'winsxs'      = @{ Categoria = 'Limpeza';    Descricao = 'Alias de Clear-WinSxS' }
    'wuclean'     = @{ Categoria = 'Limpeza';    Descricao = 'Alias de Clear-WUCache' }
}

<#
.SYNOPSIS
    Lista, filtra e pesquisa tudo que está definido neste profile (funções, aliases e variáveis globais).
.PARAMETER Categoria
    Filtra por domínio: ConfiguracaoInicial, LogTratamento, Limpeza, Rede, Utilidades,
    Helpers — ou por tipo: Aliases, Funcoes, Variaveis.
.PARAMETER Search
    Filtra por texto (busca em Nome, Descrição e Alvo).
.EXAMPLE
    Get-Profile-Help -Categoria Aliases
.EXAMPLE
    Get-Profile-Help -Search "dns"
#>
function Get-Profile-Help {
    param(
        [string]$Categoria,
        [string]$Search
    )

    $tiposEspeciais = @{ 'Aliases' = 'Alias'; 'Funcoes' = 'Função'; 'Variaveis' = 'Variável Global' }
    $itens = New-Object System.Collections.Generic.List[object]

    foreach ($nome in $Global:ProfileCategoryMap.Keys) {
        $meta = $Global:ProfileCategoryMap[$nome]

        $var = Get-Variable -Name $nome -Scope Global -ErrorAction SilentlyContinue
        if ($var) {
            $itens.Add([PSCustomObject]@{ Nome = $nome; Tipo = 'Variável Global'; Descricao = $meta.Descricao; Alvo = "`$Global:$nome"; Categoria = $meta.Categoria })
        }

        $fn = Get-Command -Name $nome -CommandType Function -ErrorAction SilentlyContinue
        if ($fn) {
            $itens.Add([PSCustomObject]@{ Nome = $nome; Tipo = 'Função'; Descricao = $meta.Descricao; Alvo = $nome; Categoria = $meta.Categoria })
        }

        $al = Get-Command -Name $nome -CommandType Alias -ErrorAction SilentlyContinue
        if ($al) {
            $itens.Add([PSCustomObject]@{ Nome = $nome; Tipo = 'Alias'; Descricao = $meta.Descricao; Alvo = $al.Definition; Categoria = $meta.Categoria })
        }
    }

    if ($Categoria) {
        if ($tiposEspeciais.ContainsKey($Categoria)) {
            $tipoAlvo = $tiposEspeciais[$Categoria]
            $itens = $itens | Where-Object { $_.Tipo -eq $tipoAlvo }
        } else {
            $itens = $itens | Where-Object { $_.Categoria -eq $Categoria }
        }
    }

    if ($Search) {
        $itens = $itens | Where-Object {
            $_.Nome -like "*$Search*" -or $_.Descricao -like "*$Search*" -or $_.Alvo -like "*$Search*"
        }
    }

    # Retorna objetos (não Format-Table) para continuar "pipeable" — ex.: Get-Profile-Help | Where-Object {...}
    # A exibição em tabela acontece automaticamente pela formatação padrão do PowerShell.
    $itens | Sort-Object Categoria, Nome | Select-Object Nome, Tipo, Descricao, Alvo, Categoria
}

function reload-profile {
    # Dot-source dentro de função roda no escopo da função: funções e aliases não voltariam à sessão.
    Write-Host "Dot-source dentro de função não recarrega o perfil na sessão atual." -ForegroundColor Yellow
    Write-Host "Rode direto no prompt:  . `$PROFILE" -ForegroundColor Cyan
}

function Show-AliasHelp {
    Write-Host "==== Aliases do perfil (lidos da sessão) ===="
    $reais = Get-Alias -ErrorAction SilentlyContinue | Where-Object { $Global:ProfileCategoryMap.ContainsKey($_.Name) } | Sort-Object Name
    if (-not $reais) {
        Write-Host "Nenhum alias do perfil encontrado." -ForegroundColor Yellow
        return
    }
    foreach ($alias in $reais) {
        Write-Host "$($alias.Name): $($alias.Definition)" -ForegroundColor Cyan
    }
    Write-Host "================================================="
}

function Show-ProfileHelp {
    Write-Host "=========== Profile Help ============"
    Get-Profile-Help | Format-Table -AutoSize | Out-Host
    Write-Host "Funções registradas em CustomFunctions:"
    $Global:CustomFunctions.GetEnumerator() | ForEach-Object { Write-Host "  $($_.Key)" }
    Write-Host "Aliases carregados:"
    if ($Global:CustomAliases.Count -eq 0) {
        Write-Host "  Nenhum alias encontrado." -ForegroundColor Yellow
    }
    else {
        foreach ($alias in $Global:CustomAliases) {
            Write-Host "  $($alias.Name) (comando: $($alias.Command))"
        }
    }
    Write-Host "----------------------------------"
}

# ============================================================================
# [FINALIZAÇÃO]
# ============================================================================

$Global:ProfileSilentLoad = $false
Write-Host "Profile completo e unificado carregado com sucesso." -ForegroundColor Green

# ============================================================================
# [POWER-UPS]
# Bloco AUTOCONTIDO: prompt (oh-my-posh), previsão de comandos (PSReadLine),
# ícones (Terminal-Icons), navegação rápida (zoxide) e busca fuzzy (PSFzf).
# Cada item só carrega se a ferramenta existir — se faltar algo, o profile
# continua sem erro.
# ============================================================================

# --- PSReadLine: previsão inline baseada no histórico + navegação melhor ---
if (Get-Module PSReadLine -ListAvailable) {
    Import-Module PSReadLine -ErrorAction SilentlyContinue
    try {
        Set-PSReadLineOption -PredictionSource HistoryAndPlugin -ErrorAction Stop
        Set-PSReadLineOption -PredictionViewStyle ListView
    } catch {
        # PSReadLine mais antigo: cai pra previsão só do histórico
        try { Set-PSReadLineOption -PredictionSource History } catch {}
    }
    Set-PSReadLineOption -HistorySearchCursorMovesToEnd
    Set-PSReadLineOption -MaximumHistoryCount 10000
    # Setas ↑/↓ filtram o histórico pelo texto já digitado
    Set-PSReadLineKeyHandler -Key UpArrow   -Function HistorySearchBackward
    Set-PSReadLineKeyHandler -Key DownArrow -Function HistorySearchForward
    # Tab abre menu de conclusão (em vez de ciclar um a um)
    Set-PSReadLineKeyHandler -Key Tab -Function MenuComplete
}

# --- Terminal-Icons: ícones de arquivo/pasta no ls / Get-ChildItem ---
if (Get-Module Terminal-Icons -ListAvailable) {
    Import-Module Terminal-Icons -ErrorAction SilentlyContinue
}

# --- zoxide: 'z pedaço-do-nome' pula pra pasta; 'zi' abre seletor interativo ---
if (Get-Command zoxide -ErrorAction SilentlyContinue) {
    Invoke-Expression (& { (zoxide init powershell | Out-String) })
}

# --- PSFzf: Ctrl+R = busca fuzzy no histórico | Ctrl+T = busca arquivos ---
if ((Get-Command fzf -ErrorAction SilentlyContinue) -and (Get-Module PSFzf -ListAvailable)) {
    Import-Module PSFzf -ErrorAction SilentlyContinue
    Set-PsFzfOption -PSReadlineChordProvider 'Ctrl+t' -PSReadlineChordReverseHistory 'Ctrl+r'
}

# --- oh-my-posh: prompt temático (exige a Nerd Font 'CaskaydiaCove NF') ---
# Trocar de tema: veja todos com  Get-PoshThemes  e mude o nome abaixo.
if (Get-Command oh-my-posh -ErrorAction SilentlyContinue) {
    $poshTheme = if ($env:POSH_THEMES_PATH) { Join-Path $env:POSH_THEMES_PATH 'powerlevel10k_rainbow.omp.json' } else { $null }
    if ($poshTheme -and (Test-Path $poshTheme)) {
        oh-my-posh init pwsh --config $poshTheme | Invoke-Expression
    } else {
        oh-my-posh init pwsh | Invoke-Expression   # tema padrão se o arquivo não existir
    }
}
# ======================= FIM DOS POWER-UPS ==================================
'@ }
        'NucleoA' { @'
###############################################################################
#   PERFIL POWERSHELL - SCRIPT SUPREMO (MODO APRIMORADO)                      #
#   Núcleo enxuto + skills carregadas sob demanda                             #
###############################################################################
# Como funciona:
#   - Este arquivo só faz o mínimo na abertura: índice de skills + stubs + power-ups.
#   - Cada skill é um arquivo "<nome>.skill.ps1" na pasta ScriptSupremo\Skills, ao lado deste.
#   - O cabeçalho da skill declara os comandos e aliases; na 1ª chamada de qualquer um
#     deles a skill é carregada (até lá existe só um stub leve com o mesmo nome).
#   - Comandos do núcleo: Get-Skills (alias skills), Import-Skill, Reload-Skills,
#     Edit-Profile (ep), reload-profile (rh), Show-ProfileHelp (ph), Show-AliasHelp (ah).

$Global:ProfileSilentLoad = $true

if (-not (Get-Variable -Name WhatIf -Scope Global -ErrorAction SilentlyContinue)) {
    $Global:WhatIf = $false
}

$Global:LogPath = Join-Path $env:LOCALAPPDATA "PowerShell-Logs"
if (-not (Test-Path $Global:LogPath)) {
    New-Item -ItemType Directory -Path $Global:LogPath -Force | Out-Null
}
$Global:LogFile = Join-Path $Global:LogPath "activity-log.txt"

# --- Funções-base (log, admin, erros) ---

'@ }
        'NucleoB' { @'

# --- Skills ---
$__raizPerfil = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $PROFILE }
$Global:SkillsRoot = Join-Path $__raizPerfil 'ScriptSupremo\Skills'
# Índice em memória: nome -> @{ Arquivo; Descricao; Comandos; Aliases; Carregada }
$Global:SkillsIndex = [ordered]@{}

function Edit-Profile {
    <# .SYNOPSIS Abre o perfil do Script Supremo no editor #>
    notepad (Join-Path $__raizPerfil 'ScriptSupremo.profile.ps1')
}

function Get-Skills {
    <#
    .SYNOPSIS
        Lista as skills, seus comandos, aliases e se já foram carregadas.
    .EXAMPLE
        Get-Skills            # todas
        Get-Skills rede       # uma skill
    #>
    param([string]$Nome)
    foreach ($k in $Global:SkillsIndex.Keys) {
        if ($Nome -and ($k -notlike $Nome)) { continue }
        $s = $Global:SkillsIndex[$k]
        $status = 'sob demanda'
        if ($s.Carregada) { $status = 'carregada' }
        [pscustomobject]@{
            Skill     = $k
            Status    = $status
            Comandos  = ($s.Comandos -join ', ')
            Aliases   = ($s.Aliases -join ', ')
            Descricao = $s.Descricao
        }
    }
}

function Import-Skill {
    <# .SYNOPSIS Carrega uma skill agora. Ex.: Import-Skill rede #>
    param([Parameter(Mandatory = $true, Position = 0)][string]$Nome)
    $skill = $Global:SkillsIndex[$Nome]
    if (-not $skill) { Write-Warning "Skill '$Nome' não encontrada. Use Get-Skills."; return }
    . $skill.Arquivo
    $skill.Carregada = $true
}

function Reload-Skills {
    <# .SYNOPSIS Re-indexa a pasta de skills e recria os stubs #>
    $Global:SkillsIndex.Clear()
    if (-not (Test-Path -LiteralPath $Global:SkillsRoot)) { return }
    foreach ($arq in (Get-ChildItem -LiteralPath $Global:SkillsRoot -Filter '*.skill.ps1' -File | Sort-Object Name)) {
        $nome = $arq.Name -replace '\.skill\.ps1$', ''
        $desc = ''; $cmds = @(); $als = @()
        foreach ($linha in (Get-Content -LiteralPath $arq.FullName -TotalCount 12 -Encoding UTF8)) {
            if ($linha -match '^#\s*Descri\S*:\s*(.+)$') { $desc = $Matches[1].Trim() }
            elseif ($linha -match '^#\s*Comandos:\s*(.+)$') { $cmds = @($Matches[1] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            elseif ($linha -match '^#\s*Aliases:\s*(.+)$') { $als = @($Matches[1] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        }
        $Global:SkillsIndex[$nome] = @{ Arquivo = $arq.FullName; Descricao = $desc; Comandos = $cmds; Aliases = $als; Carregada = $false }
        foreach ($cmd in $cmds) {
            $corpo = "if (`$Global:SkillsIndex['$nome'].Carregada) { throw 'Skill $nome carregada, mas não define $cmd.' }; Import-Skill '$nome'; $cmd @args"
            Set-Item -Path "Function:\global:$cmd" -Value ([scriptblock]::Create($corpo))
        }
        foreach ($par in $als) {
            $p = $par -split '=', 2
            if ($p.Count -eq 2) { Set-Alias -Name $p[0] -Value $p[1] -Scope Global }
        }
    }
}

function reload-profile {
    # Dot-source dentro de função roda no escopo da função: funções e aliases não voltariam à sessão.
    Write-Host "Dot-source dentro de função não recarrega o perfil na sessão atual." -ForegroundColor Yellow
    Write-Host "Rode direto no prompt:  . `$PROFILE" -ForegroundColor Cyan
}

function Show-AliasHelp {
    Write-Host "==== Aliases do perfil (lidos da sessão) ===="
    $nomes = @('ah', 'ep', 'ph', 'rh', 'skills')
    foreach ($k in $Global:SkillsIndex.Keys) {
        foreach ($par in $Global:SkillsIndex[$k].Aliases) { $nomes += ($par -split '=', 2)[0] }
    }
    Get-Alias -Name $nomes -ErrorAction SilentlyContinue | Sort-Object Name |
        ForEach-Object { Write-Host "$($_.Name): $($_.Definition)" -ForegroundColor Cyan }
    Write-Host "============================================="
}

function Show-ProfileHelp {
    Write-Host "=========== Profile Help ============"
    Get-Skills | Format-Table -AutoSize -Wrap | Out-Host
    Write-Host "Núcleo: Get-Skills (skills), Import-Skill, Reload-Skills, Edit-Profile (ep), reload-profile (rh), Show-AliasHelp (ah)"
    Write-Host "----------------------------------"
}

Set-Alias ah     Show-AliasHelp
Set-Alias ep     Edit-Profile
Set-Alias ph     Show-ProfileHelp
Set-Alias rh     reload-profile
Set-Alias skills Get-Skills

Reload-Skills

$Global:ProfileSilentLoad = $false
Write-Host "Perfil Script Supremo (aprimorado) carregado. Digite 'skills' para listar as skills." -ForegroundColor Green

'@ }
    }
}

function Backup-PerfilPowerShell {
    <#
    .SYNOPSIS
        Copia para a pasta de backup o perfil do usuário, o arquivo próprio do Supremo e a pasta de skills (os que existirem).
    .DESCRIPTION
        Só executa a cópia; confirmação (-WhatIf/-Confirm) e modo simulação ficam com quem chama.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$BackupDir,
        [Parameter(Mandatory = $true)][string]$Destino,
        [Parameter(Mandatory = $true)][string]$ArquivoSupremo,
        [Parameter(Mandatory = $true)][string]$PastaSkills,
        [switch]$CopiarDestino
    )
    New-Item -ItemType Directory -Path $BackupDir -Force -ErrorAction Stop | Out-Null
    if ($CopiarDestino) { Copy-Item -LiteralPath $Destino -Destination (Join-Path $BackupDir (Split-Path -Leaf $Destino)) -Force -ErrorAction Stop }
    if (Test-Path -LiteralPath $ArquivoSupremo) { Copy-Item -LiteralPath $ArquivoSupremo -Destination (Join-Path $BackupDir 'ScriptSupremo.profile.ps1') -Force -ErrorAction Stop }
    if (Test-Path -LiteralPath $PastaSkills) { Copy-Item -LiteralPath $PastaSkills -Destination (Join-Path $BackupDir 'Skills') -Recurse -Force -ErrorAction Stop }
}

function Install-PowerShellProfile {
    <#
    .SYNOPSIS
        Instala/atualiza o perfil PowerShell de produtividade (logs, limpeza,
        rede, PSReadLine/oh-my-posh/Terminal-Icons/zoxide/PSFzf) no notebook
        onde este script está rodando.
    .DESCRIPTION
        Grava uma cópia "limpa" do perfil pessoal do Regnon
        (Microsoft.PowerShell_profile.ps1) em $PROFILE.CurrentUserCurrentHost
        desta máquina. "Limpa" porque tira 3 itens que só existem no
        computador pessoal dele e não fariam sentido/não funcionariam em
        outro notebook: a função Projetos (abre um script do Google Drive
        pessoal), a função Megasync/mega (idem, aponta pra outro script
        pessoal — e ainda estava duplicada 2x no arquivo original) e o
        alias Camfix (que virou a função Invoke-CamFix deste mesmo script,
        na categoria Ferramentas — não precisa mais do alias). O resto é
        idêntico ao perfil original: funções de log/limpeza/rede, aliases,
        e o bloco de "power-ups" (PSReadLine, Terminal-Icons, zoxide, PSFzf,
        oh-my-posh — cada um só ativa se a ferramenta já estiver instalada
        na máquina, então não quebra nada se faltar alguma).

        NÃO sobrescreve o perfil existente: o perfil do Supremo vai para o
        arquivo próprio ScriptSupremo.profile.ps1 (UTF-8 com BOM, na mesma
        pasta do perfil) e ao perfil existente é anexada UMA linha de dot-source
        protegida por Test-Path, depois de backup em
        C:\ScriptsLogs\PerfilPowerShell_Backup_<data>\ (a menos que -SemBackup).
        Se a pasta do perfil tiver Skills\*.skill.ps1 ou o perfil for v2
        (núcleo + skills), aborta com aviso e não altera nada.
        Suporta -WhatIf/-Confirm. Depois de instalado, é preciso abrir um
        novo terminal (ou rodar ". $PROFILE") pra carregar.
    .PARAMETER Modo
        Basico (padrão): perfil completo em um arquivo, como antes.
        Aprimorado: núcleo enxuto + skills (ScriptSupremo\Skills\*.skill.ps1)
        carregadas sob demanda; liste com o comando Get-Skills (alias skills).
    .PARAMETER SemBackup
        Desativa o backup automático antes de alterar arquivos existentes.
    .EXAMPLE
        Install-PowerShellProfile
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [ValidateSet('Basico', 'Aprimorado')]
        [string]$Modo = 'Basico',
        [switch]$SemBackup
    )

    $conteudoProfile = Get-PerfilSupremoTexto -Parte Basico

    $activity = "Instalação do Perfil PowerShell"

    try {
        $destino = $PROFILE.CurrentUserCurrentHost
        Grant-WriteProgress -Activity $activity -Status "Preparando..." -PercentComplete 10
        $pastaDestino = Split-Path -Parent $destino
        $arquivoSupremo = Join-Path $pastaDestino 'ScriptSupremo.profile.ps1'
        $pastaSkills = Join-Path $pastaDestino 'ScriptSupremo\Skills'
        $utf8Bom = New-Object System.Text.UTF8Encoding($true)

        # (a) Perfil v2 (núcleo + Skills\*.skill.ps1) ou pasta Skills do usuário: não mexe em nada.
        $pastaSkillsUsuario = Join-Path $pastaDestino 'Skills'
        $temSkillsUsuario = $false
        if (Test-Path -LiteralPath $pastaSkillsUsuario) {
            $temSkillsUsuario = (@(Get-ChildItem -LiteralPath $pastaSkillsUsuario -Filter '*.skill.ps1' -File -ErrorAction SilentlyContinue)).Count -gt 0
        }
        $ehPerfilV2 = $false
        if (Test-Path -LiteralPath $destino) {
            $ehPerfilV2 = [bool](Select-String -LiteralPath $destino -Pattern 'SkillsRoot|SkillsIndex|\.skill\.ps1' -Quiet -ErrorAction SilentlyContinue)
        }
        if ($temSkillsUsuario -or $ehPerfilV2) {
            Write-Log "Perfil v2 (Skills\*.skill.ps1) detectado em '$pastaDestino'. Instalação abortada, nenhuma alteração feita." -Type Warning
            return
        }

        if (-not (Test-Path -LiteralPath $pastaDestino)) {
            if ($PSCmdlet.ShouldProcess($pastaDestino, "criar pasta do profile")) {
                if (-not (Test-ModoSimulacao)) { New-Item -ItemType Directory -Path $pastaDestino -Force -ErrorAction Stop | Out-Null }
            }
        }

        # (c) Monta o conteúdo do arquivo próprio: básico = perfil embutido; aprimorado = núcleo enxuto + skills.
        $conteudoFinal = $conteudoProfile
        $skillsGeradas = @{}
        if ($Modo -eq 'Aprimorado') {
            $erros = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($conteudoProfile, [ref]$null, [ref]$erros)
            $funcoes = @{}
            foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) { $funcoes[$f.Name] = $f.Extent.Text }
            # Aliases do perfil embutido: nome -> comando
            $aliasesPerfil = @{}
            foreach ($m in [regex]::Matches($conteudoProfile, '(?m)^Set-Alias\s+(\S+)\s+(\S+)')) { $aliasesPerfil[$m.Groups[1].Value] = $m.Groups[2].Value }

            $grupos = [ordered]@{
                limpeza    = @{ Desc = 'Limpeza e otimização do sistema'; Funcs = @('Clear-DeepSystemCleanup', 'Clear-Prefetch', 'Clear-PrintSpooler', 'Clear-TemporaryFiles', 'Clear-WinSxS', 'Clear-WUCache', 'Grant-Cleanup', 'New-ChkDsk', 'Optimize-Volumes', 'Remove-WindowsOld') }
                rede       = @{ Desc = 'Rede: ARP, DNS e IPv6'; Funcs = @('Clear-ARP', 'Clear-DNS', 'Disable-IPv6', 'Set-DnsGoogleCloudflare') }
                utilidades = @{ Desc = 'Utilidades gerais (log, explorer, informações do sistema)'; Funcs = @('flushdns', 'Get-Log', 'Restart-Explorer', 'sysinfo') }
            }
            foreach ($nomeGrupo in $grupos.Keys) {
                $g = $grupos[$nomeGrupo]
                $corpo = New-Object System.Collections.Generic.List[string]
                $aliasesGrupo = New-Object System.Collections.Generic.List[string]
                foreach ($fn in $g.Funcs) {
                    if (-not $funcoes.ContainsKey($fn)) { throw "Função '$fn' não encontrada no perfil embutido (skill $nomeGrupo)." }
                    # "function global:" garante que a função fique visível depois do dot-source dentro de Import-Skill
                    $corpo.Add(($funcoes[$fn] -replace '^function\s+', 'function global:'))
                    $corpo.Add('')
                }
                foreach ($a in ($aliasesPerfil.Keys | Sort-Object)) {
                    if ($g.Funcs -contains $aliasesPerfil[$a]) {
                        $aliasesGrupo.Add("$a=$($aliasesPerfil[$a])")
                        $corpo.Add("Set-Alias -Name $a -Value $($aliasesPerfil[$a]) -Scope Global")
                    }
                }
                $cabecalho = @(
                    "# Skill: $nomeGrupo",
                    "# Descrição: $($g.Desc)",
                    "# Comandos: $($g.Funcs -join ', ')",
                    "# Aliases: $($aliasesGrupo -join ', ')",
                    '# Gerada pelo Script Supremo (Install-PowerShellProfile -Modo Aprimorado). Carregada sob demanda.',
                    ''
                )
                $skillsGeradas["$nomeGrupo.skill.ps1"] = (($cabecalho + $corpo) -join "`r`n")
            }

            $nomesNucleo = 'Confirm-User', 'Grant-WriteProgress', 'Protect-Action', 'Require-Admin', 'Test-IsAdmin', 'Update-SystemErrorMessage', 'Write-Log'
            $textoNucleo = ($nomesNucleo | ForEach-Object {
                    if (-not $funcoes.ContainsKey($_)) { throw "Função '$_' não encontrada no perfil embutido (núcleo)." }
                    $funcoes[$_] + "`r`n"
                }) -join "`r`n"
            $posPowerUps = $conteudoProfile.IndexOf('# --- PSReadLine')
            if ($posPowerUps -lt 0) { throw 'Bloco de power-ups não encontrado no perfil embutido.' }
            $powerUps = $conteudoProfile.Substring($posPowerUps)

            $nucleoA = Get-PerfilSupremoTexto -Parte NucleoA
            $nucleoB = Get-PerfilSupremoTexto -Parte NucleoB
            $conteudoFinal = $nucleoA + $textoNucleo + $nucleoB + $powerUps
        }

        # Existe algo a alterar? Backup antes de qualquer gravação (perfil do usuário, arquivo próprio e skills).
        $linhaJaPresente = $false
        if (Test-Path -LiteralPath $destino) {
            $linhaJaPresente = [bool](Select-String -LiteralPath $destino -SimpleMatch 'ScriptSupremo.profile.ps1' -Quiet -ErrorAction SilentlyContinue)
        }
        $vaiAlterarDestino = (Test-Path -LiteralPath $destino) -and (-not $linhaJaPresente)
        $haAlgoParaSalvar = $vaiAlterarDestino -or (Test-Path -LiteralPath $arquivoSupremo) -or (Test-Path -LiteralPath $pastaSkills)
        if ($haAlgoParaSalvar) {
            if (-not $SemBackup) {
                $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
                $backupDir = Join-Path (Get-SupremoPastaLogs) "PerfilPowerShell_Backup_$ts"
                if ($PSCmdlet.ShouldProcess($pastaDestino, "fazer backup antes de alterar")) {
                    if (-not (Test-ModoSimulacao)) {
                        Backup-PerfilPowerShell -BackupDir $backupDir -Destino $destino -ArquivoSupremo $arquivoSupremo -PastaSkills $pastaSkills -CopiarDestino:$vaiAlterarDestino
                        Write-Log "Backup salvo em '$backupDir'." -Type Info
                    } else {
                        Write-Log "Modo WhatIf: backup seria salvo em '$backupDir'." -Type Debug
                    }
                }
            } else {
                Write-Log "AVISO: -SemBackup ativo, arquivos existentes serão alterados sem backup." -Type Warning
            }
        }

        # (b) + (d) Perfil do Supremo em arquivo próprio, UTF-8 com BOM.
        Grant-WriteProgress -Activity $activity -Status "Gravando '$arquivoSupremo'..." -PercentComplete 60
        if ($PSCmdlet.ShouldProcess($arquivoSupremo, "gravar perfil do Script Supremo (modo $Modo)")) {
            if (-not (Test-ModoSimulacao)) {
                [System.IO.File]::WriteAllText($arquivoSupremo, $conteudoFinal, $utf8Bom)
                if ($Modo -eq 'Aprimorado') {
                    New-Item -ItemType Directory -Path $pastaSkills -Force -ErrorAction Stop | Out-Null
                    foreach ($nomeArq in ($skillsGeradas.Keys | Sort-Object)) {
                        [System.IO.File]::WriteAllText((Join-Path $pastaSkills $nomeArq), $skillsGeradas[$nomeArq], $utf8Bom)
                    }
                }
            } else {
                Write-Log "Modo WhatIf: perfil seria gravado em '$arquivoSupremo'." -Type Debug
            }
        }

        # Uma única linha de dot-source (ASCII, protegida por Test-Path) no perfil existente; não duplica.
        $linhaDotSource = 'if (Test-Path -LiteralPath "$PSScriptRoot\ScriptSupremo.profile.ps1") { . "$PSScriptRoot\ScriptSupremo.profile.ps1" }  # Script Supremo (Colegio)'
        if ($linhaJaPresente) {
            Write-Log "O perfil '$destino' já carrega o ScriptSupremo.profile.ps1; nada a anexar." -Type Debug
        }
        elseif ($PSCmdlet.ShouldProcess($destino, "anexar a linha que carrega o ScriptSupremo.profile.ps1")) {
            if (-not (Test-ModoSimulacao)) {
                if (Test-Path -LiteralPath $destino) {
                    [System.IO.File]::AppendAllText($destino, "`r`n$linhaDotSource`r`n", $utf8Bom)
                } else {
                    [System.IO.File]::WriteAllText($destino, "$linhaDotSource`r`n", $utf8Bom)
                }
                Write-Log "Perfil PowerShell ($Modo) instalado: '$arquivoSupremo' carregado por '$destino'. Abra um novo terminal (ou rode '. `$PROFILE') pra carregar." -Type Success
            } else {
                Write-Log "Modo WhatIf: a linha de carga seria anexada a '$destino'." -Type Debug
            }
        }
    } catch {
        Write-Log "ERRO ao instalar o perfil PowerShell: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
        Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
    } finally {
        Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
    }
}

#endregion

#region → FUNÇÕES DE REDE E IMPRESSORAS (AJUSTADAS)

function Read-SenhaWifi([string]$ssid) {
    # Janela com a senha mascarada. Não grava nada: devolve a senha em texto só para esta execução.
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $janela = New-Object System.Windows.Forms.Form
    $janela.Text = 'Wi-Fi'
    $janela.Size = New-Object System.Drawing.Size(380, 170)
    $janela.StartPosition = 'CenterScreen'
    $janela.FormBorderStyle = 'FixedDialog'
    $janela.MaximizeBox = $false; $janela.MinimizeBox = $false; $janela.TopMost = $true
    $rotulo = New-Object System.Windows.Forms.Label
    $rotulo.Text = "Senha da rede: $ssid"
    $rotulo.Location = New-Object System.Drawing.Point(15, 15); $rotulo.AutoSize = $true
    $campo = New-Object System.Windows.Forms.TextBox
    $campo.Location = New-Object System.Drawing.Point(15, 45); $campo.Size = New-Object System.Drawing.Size(335, 25)
    $campo.PasswordChar = [char]'*'
    $ok = New-Object System.Windows.Forms.Button
    $ok.Text = 'OK'; $ok.Location = New-Object System.Drawing.Point(180, 85); $ok.DialogResult = 'OK'
    $cancelar = New-Object System.Windows.Forms.Button
    $cancelar.Text = 'Pular'; $cancelar.Location = New-Object System.Drawing.Point(265, 85); $cancelar.DialogResult = 'Cancel'
    $janela.AcceptButton = $ok; $janela.CancelButton = $cancelar
    $janela.Controls.AddRange(@($rotulo, $campo, $ok, $cancelar))
    try {
        if ($janela.ShowDialog() -eq 'OK' -and $campo.Text) { return $campo.Text }
        return $null
    }
    finally { $janela.Dispose() }
}

function Add-WiFiNetwork {
    [CmdletBinding(SupportsShouldProcess = $true)]
    # Cadastra a rede "VemProMundo - Adm" para todos os usuários. A senha é pedida numa janela
    # (ou recebida por parâmetro, na GUI) e nunca fica em arquivo do repositório.
    # O arquivo temporário do perfil, que contém a senha em texto claro, é apagado ao final.
    param([string]$WifiKey)
    $wifiName = 'VemProMundo - Adm'
    Write-Log -Message "Configurando Wi-Fi '$wifiName'..." -Type Info

    if (netsh wlan show profile name="$wifiName" 2>$null | Select-String 'Nome do perfil|Profile name') {
        Write-Log -Message "Rede '$wifiName' já cadastrada." -Type Debug
        return
    }
    if (-not $WifiKey) { $WifiKey = Read-SenhaWifi $wifiName }
    if (-not $WifiKey) { Write-Log -Message "Senha não informada: rede '$wifiName' não cadastrada." -Type Warning; return }

    $chave = [System.Security.SecurityElement]::Escape($WifiKey)
    $profilePath = Join-Path $env:TEMP 'VemProMundo_-_Adm.xml'
    $wifiProfile = @"
<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>$wifiName</name>
    <SSIDConfig><SSID><name>$wifiName</name></SSID></SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>auto</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>WPA2PSK</authentication>
                <encryption>AES</encryption>
                <useOneX>false</useOneX>
            </authEncryption>
            <sharedKey>
                <keyType>passPhrase</keyType>
                <protected>false</protected>
                <keyMaterial>$chave</keyMaterial>
            </sharedKey>
        </security>
    </MSM>
</WLANProfile>
"@
    try {
        if ($PSCmdlet.ShouldProcess($wifiName, 'adicionar rede Wi-Fi')) {
            $wifiProfile | Out-File -FilePath $profilePath -Encoding UTF8 -ErrorAction Stop
            netsh wlan add profile filename="$profilePath" user=all | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "netsh código $LASTEXITCODE" }
            Write-Log -Message "Rede Wi-Fi '$wifiName' adicionada." -Type Success
        }
    }
    catch { Write-Log -Message "ERRO ao adicionar Wi-Fi '$wifiName': $($_.Exception.Message)" -Type Error }
    finally {
        if (Test-Path -LiteralPath $profilePath) { Remove-Item -LiteralPath $profilePath -Force -ErrorAction SilentlyContinue }
        $wifiProfile = $null; $chave = $null; $WifiKey = $null
    }
}

function Test-ConsoleInterativoSupremo {
    # Verdadeiro só em console real, com usuário presente e fora do modo desatendido.
    # Falso no runspace de fundo da GUI, com stdin redirecionado ou em tarefa agendada.
    if ($Unattended) { return $false }
    if ($Host.Name -ne 'ConsoleHost') { return $false }
    if (-not [Environment]::UserInteractive) { return $false }
    try { if ([Console]::IsInputRedirected) { return $false } } catch { return $false }
    return $true
}

function Read-SenhaConfirmada([string]$rotulo) {
    # Pede a senha duas vezes na console. Devolve SecureString ou $null se não conferir.
    # Só deve ser chamada no ramo interativo (ver Test-ConsoleInterativoSupremo).
    $s1 = Read-Host $rotulo -AsSecureString
    $s2 = Read-Host 'Repita a senha' -AsSecureString
    $t1 = [System.Net.NetworkCredential]::new('', $s1).Password
    $t2 = [System.Net.NetworkCredential]::new('', $s2).Password
    $confere = ($t1 -eq $t2) -and (-not [string]::IsNullOrEmpty($t1))
    $t1 = $null; $t2 = $null
    if ($confere) { return $s1 }
    return $null
}

function Invoke-ContasEscola {
    [CmdletBinding(SupportsShouldProcess = $true)]
    # Conta Suporte (administradora, para manutenção) e conta Colégio (padrão, para o uso diário).
    # As senhas vêm por parâmetro SecureString ou são digitadas em console interativo; nunca são gravadas.
    # Na GUI/runspace/desatendido não há prompt: a conta sem senha é pulada com Warning.
    param(
        [securestring]$SenhaSuporte,
        [securestring]$SenhaColegio
    )
    Write-Log -Message "Configurando contas: Suporte (administração) e Colégio (padrão)..." -Type Info

    $contas = @(
        @{ Nome = 'Suporte'; Sid = 'S-1-5-32-544'; Full = 'Suporte CMS';            Desc = 'Administração do computador'; Senha = $SenhaSuporte; Rotulo = 'administradora' }
        @{ Nome = 'Colégio'; Sid = 'S-1-5-32-545'; Full = 'Colégio Mundo do Saber'; Desc = 'Conta padrão do colégio';    Senha = $SenhaColegio; Rotulo = 'padrão, sem administrador' }
    )
    foreach ($c in $contas) {
        if (Get-LocalUser -Name $c.Nome -ErrorAction SilentlyContinue) {
            Write-Log -Message "Conta $($c.Nome) já existe." -Type Debug
            continue
        }
        if (-not $PSCmdlet.ShouldProcess($c.Nome, "criar conta $($c.Rotulo)")) { continue }

        $senha = $c.Senha
        if (-not $senha) {
            if (Test-ConsoleInterativoSupremo) {
                $senha = Read-SenhaConfirmada "Senha para a conta $($c.Nome)"
                if (-not $senha) { Write-Log -Message "Senha vazia ou divergente: conta $($c.Nome) não criada." -Type Error; continue }
            }
            else {
                Write-Log -Message "Conta $($c.Nome) não criada: sem console interativo e sem senha por parâmetro (-SenhaSuporte/-SenhaColegio)." -Type Warning
                continue
            }
        }
        try {
            New-LocalUser -Name $c.Nome -Password $senha -FullName $c.Full -Description $c.Desc -ErrorAction Stop | Out-Null
            try {
                Add-LocalGroupMember -SID $c.Sid -Member $c.Nome -ErrorAction Stop
            }
            catch {
                # Evita conta órfã sem grupo: desfaz a criação e relata
                Remove-LocalUser -Name $c.Nome -ErrorAction SilentlyContinue
                throw
            }
            Write-Log -Message "Conta $($c.Nome) criada ($($c.Rotulo))." -Type Success
        }
        catch { Write-Log -Message "ERRO ao criar a conta $($c.Nome): $($_.Exception.Message)" -Type Error }
    }

    # Tira Colégio dos administradores só com a sessão Suporte ativa (evita perder o acesso no meio)
    if ($env:USERNAME -eq 'Suporte') {
        try {
            $ehAdmin = Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Where-Object { $_.Name -like '*\Colégio' }
            if (-not $ehAdmin) {
                Write-Log -Message "Conta Colégio já não está nos administradores." -Type Debug
            }
            elseif ($PSCmdlet.ShouldProcess('Colégio', 'remover do grupo Administradores')) {
                Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member 'Colégio' -ErrorAction Stop
                Write-Log -Message "Conta Colégio fora dos administradores (vale no próximo login)." -Type Success
            }
        }
        catch { Write-Log -Message "ERRO ao tirar Colégio dos administradores: $($_.Exception.Message)" -Type Error }
    }
    else {
        Write-Log -Message "Para tirar Colégio dos administradores, entre com a conta Suporte e rode de novo." -Type Warning
    }
}

function Install-PortableApps {
    [CmdletBinding(SupportsShouldProcess = $true)]
    # Copia apps portáteis de uma pasta compartilhada para C:\Portateis e cria atalho no menu Iniciar.
    # Cada subpasta com um .exe aparece na janela com checkbox; só os marcados são copiados.
    param(
        [string]$Origem = (Join-Path (Get-CmsPastaTecnologia) 'Portateis'),
        [string]$Destino = 'C:\Portateis'
    )
    Write-Log -Message "Procurando apps portáteis em $Origem..." -Type Info
    if (-not (Test-Path -LiteralPath $Origem)) { Write-Log -Message "Pasta de portáteis não encontrada: $Origem" -Type Warning; return }

    $itens = @()
    foreach ($pasta in (Get-ChildItem -LiteralPath $Origem -Directory)) {
        $exe = Get-ChildItem -LiteralPath $pasta.FullName -Filter '*.exe' -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notmatch 'unins|setup|install|update|crash' } | Select-Object -First 1
        if ($exe) {
            $itens += [pscustomobject]@{
                Texto   = "$($pasta.Name)  ($($exe.Name))"
                Valor   = [pscustomobject]@{ Nome = $pasta.Name; Pasta = $pasta.FullName; Exe = $exe.Name }
                Marcado = $false
            }
        }
    }
    if ($itens.Count -eq 0) { Write-Log -Message "Nenhum app portátil encontrado em $Origem." -Type Info; return }

    $escolhidos = Show-CheckboxPicker -Titulo 'Apps portáteis (marque os que deseja instalar)' -Itens $itens
    if (-not $escolhidos) { Write-Log -Message "Nenhum app portátil escolhido." -Type Info; return }

    New-Item -ItemType Directory -Force -Path $Destino | Out-Null
    $wsh = New-Object -ComObject WScript.Shell
    foreach ($e in $escolhidos) {
        $v = $e.Valor
        if (-not $PSCmdlet.ShouldProcess($v.Nome, 'copiar app portátil')) { continue }
        try {
            $alvo = Join-Path $Destino $v.Nome
            Copy-Item -LiteralPath $v.Pasta -Destination $alvo -Recurse -Force
            $atalho = $wsh.CreateShortcut((Join-Path ([Environment]::GetFolderPath('CommonPrograms')) "$($v.Nome).lnk"))
            $atalho.TargetPath = Join-Path $alvo $v.Exe
            $atalho.WorkingDirectory = $alvo
            $atalho.Save()
            Write-Log -Message "App portátil instalado: $($v.Nome)" -Type Success
        }
        catch { Write-Log -Message "ERRO ao instalar '$($v.Nome)': $($_.Exception.Message)" -Type Error }
    }
}

function Show-CheckboxPicker {
    # Janela com checkbox, "Marcar todos" e "Desmarcar todos". Devolve os itens marcados ou $null.
    # Cada item: @{ Texto = '...'; Valor = <qualquer>; Marcado = $true/$false }
    [CmdletBinding()]
    param([string]$Titulo, [object[]]$Itens)
    Add-Type -AssemblyName PresentationFramework -ErrorAction SilentlyContinue
    Add-Type -AssemblyName PresentationCore -ErrorAction SilentlyContinue
    Add-Type -AssemblyName WindowsBase -ErrorAction SilentlyContinue

    $win = New-Object System.Windows.Window
    $win.Title = $Titulo
    $win.Width = 620; $win.Height = 600
    $win.WindowStartupLocation = 'CenterScreen'; $win.Topmost = $true
    $grid = New-Object System.Windows.Controls.Grid
    $r1 = New-Object System.Windows.Controls.RowDefinition; $r1.Height = New-Object System.Windows.GridLength(1, [System.Windows.GridUnitType]::Star)
    $r2 = New-Object System.Windows.Controls.RowDefinition; $r2.Height = 'Auto'
    [void]$grid.RowDefinitions.Add($r1); [void]$grid.RowDefinitions.Add($r2)

    $scroll = New-Object System.Windows.Controls.ScrollViewer
    $scroll.VerticalScrollBarVisibility = 'Auto'
    $painel = New-Object System.Windows.Controls.StackPanel
    $painel.Margin = '12'
    $scroll.Content = $painel
    [System.Windows.Controls.Grid]::SetRow($scroll, 0)
    [void]$grid.Children.Add($scroll)

    $checks = @()
    foreach ($item in $Itens) {
        $cb = New-Object System.Windows.Controls.CheckBox
        $cb.Content = $item.Texto
        $cb.IsChecked = [bool]$item.Marcado
        $cb.Margin = '0,3,0,3'
        [void]$painel.Children.Add($cb)
        $checks += [pscustomobject]@{ Caixa = $cb; Item = $item }
    }

    $botoes = New-Object System.Windows.Controls.StackPanel
    $botoes.Orientation = 'Horizontal'; $botoes.HorizontalAlignment = 'Right'; $botoes.Margin = '12'
    [System.Windows.Controls.Grid]::SetRow($botoes, 1)
    [void]$grid.Children.Add($botoes)
    $bMarcar = New-Object System.Windows.Controls.Button; $bMarcar.Content = 'Marcar todos'; $bMarcar.Padding = '10,4'; $bMarcar.Margin = '0,0,8,0'
    $bDesmarcar = New-Object System.Windows.Controls.Button; $bDesmarcar.Content = 'Desmarcar todos'; $bDesmarcar.Padding = '10,4'; $bDesmarcar.Margin = '0,0,8,0'
    $bOk = New-Object System.Windows.Controls.Button; $bOk.Content = 'Aplicar aos marcados'; $bOk.Padding = '10,4'; $bOk.Margin = '0,0,8,0'
    $bCancelar = New-Object System.Windows.Controls.Button; $bCancelar.Content = 'Cancelar'; $bCancelar.Padding = '10,4'
    foreach ($b in $bMarcar, $bDesmarcar, $bOk, $bCancelar) { [void]$botoes.Children.Add($b) }

    $script:selecaoBloat = $null
    $bMarcar.Add_Click({ foreach ($c in $checks) { $c.Caixa.IsChecked = $true } })
    $bDesmarcar.Add_Click({ foreach ($c in $checks) { $c.Caixa.IsChecked = $false } })
    $bOk.Add_Click({
        $script:selecaoBloat = @($checks | Where-Object { $_.Caixa.IsChecked -eq $true } | ForEach-Object { $_.Item })
        $win.DialogResult = $true; $win.Close()
    })
    $bCancelar.Add_Click({ $win.DialogResult = $false; $win.Close() })

    $win.Content = $grid
    [void]$win.ShowDialog()
    return $script:selecaoBloat
}

function Get-BloatwareUninstallCommand {
    # Interpreta a string de desinstalação de um programa Win32 (registro) e devolve como executar sem janela.
    # Só interpreta (não executa nada). Devolve: Tipo ('Msi' | 'Exe' | $null), Exe, Args, Motivo (quando não dá para automatizar).
    # Regras: MSI exige GUID válido (usa /x); Inno (unins*.exe) ganha /VERYSILENT; demais só rodam se a string
    # (de preferência QuietUninstallString) já trouxer argumento silencioso. Nunca inventa /S.
    [CmdletBinding()]
    param(
        [string]$Texto,
        [switch]$Silenciosa   # $true quando a string veio de QuietUninstallString
    )
    $r = [pscustomobject]@{ Tipo = $null; Exe = $null; Args = $null; Motivo = $null }
    if ([string]::IsNullOrWhiteSpace($Texto)) { $r.Motivo = 'string de desinstalação vazia'; return $r }

    if ($Texto -match '(?i)msiexec') {
        $guid = [regex]::Match($Texto, '\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}').Value
        if (-not $guid) { $r.Motivo = 'sem GUID MSI válido'; return $r }
        $r.Tipo = 'Msi'; $r.Exe = 'msiexec.exe'; $r.Args = "/x $guid /qn /norestart"
        return $r
    }

    # Separa executável e argumentos reais (com ou sem aspas)
    $exe = $null; $argumentos = ''
    if ($Texto -match '^\s*"([^"]+)"\s*(.*)$')           { $exe = $Matches[1]; $argumentos = $Matches[2] }
    elseif ($Texto -match '^\s*(.+?\.exe)(?:\s+(.*))?$') { $exe = $Matches[1]; $argumentos = [string]$Matches[2] }
    if (-not $exe) { $r.Motivo = 'string de desinstalação não reconhecida'; return $r }
    if ($exe -match '(?i)(^|\\)rundll32\.exe$') { $r.Motivo = 'desinstalador via rundll32 (não silencioso)'; return $r }

    $silencioso = $Silenciosa.IsPresent -or ($argumentos -match '(?i)(^|\s)[/-](very)?silent(\s|$)|(^|\s)[/-]quiet(\s|$)|(^|\s)/qn(\s|$)|(^|\s)/S(\s|$)')
    if (-not $silencioso -and $exe -match '(?i)(^|\\)unins\d*\.exe$') {
        # Inno Setup
        $argumentos = ($argumentos + ' /VERYSILENT /NORESTART /SUPPRESSMSGBOXES').Trim()
        $silencioso = $true
    }
    if (-not $silencioso) { $r.Motivo = 'sem desinstalação silenciosa; remova manualmente'; return $r }
    $r.Tipo = 'Exe'; $r.Exe = $exe; $r.Args = $argumentos
    return $r
}

function Invoke-BloatwareReview {
    [CmdletBinding(SupportsShouldProcess = $true)]
    # 1) Varre apps Appx (todas as contas) e programas Win32 instalados.
    # 2) Mostra o relatório com checkbox (marcados os que costumam ser bloatware de fornecedor/consumo).
    # 3) Remove só o que foi marcado. Gera o relatório em texto em C:\ScriptsLogs.
    # Modo sem tela: -SomenteRelatorio só gera o relatório; -Itens remove os nomes informados sem abrir a janela.
    # Sessão não interativa sem -Itens também só gera o relatório (nunca trava esperando janela).
    param(
        [string[]]$Itens,
        [switch]$SomenteRelatorio
    )
    Write-Log -Message "Varredura de bloatware: montando o relatório..." -Type Info

    # Nunca mostrar componentes do Windows, Store, Terminal, Calculadora, codecs, runtimes ou drivers
    $nucleo = '^Microsoft\.Windows\.(?!DevHome)|^Microsoft\.Store|^Microsoft\.Desktop|^Microsoft\.UI|^Microsoft\.VCLibs|^Microsoft\.NET|^Microsoft\.SecHealthUI|^Microsoft\.AAD|^MicrosoftWindows\.Client|^Microsoft\.Winget|^Windows\.|^Microsoft\.Services\.Store|^Microsoft\.Xaml|^Microsoft\.AsyncText|^Microsoft\.Accounts|^Microsoft\.Credential|^Microsoft\.Bio|^Microsoft\.ECApp|^Microsoft\.LockApp|^Microsoft\.CloudExperience|^Microsoft\.Win32|^Microsoft\.Authentication' +
              '|^Microsoft\.Windows(Store|Terminal|Calculator|Notepad|Camera|Alarms|SoundRecorder|AppRuntime|Photos)|^Microsoft\.(Photos|Paint|ScreenSketch|MSPaint)\b|^Microsoft\.WindowsAppRuntime|^MicrosoftCorporationII\.WinAppRuntime|^Microsoft\.(HEVC|VP9|Webp|WebMedia|HEIF|AV1|RawImage)\w*Extension|^NVIDIACorp\.|^RealtekSemiconductorCorp\.|^Microsoft\.MicrosoftEdge|^Microsoft\.Edge(?!\.GameAssist)'
    # Marcados por padrão (podem ser desmarcados na janela). Nomes inteiros, sem substrings amplas
    # (Phone, Family, Maps, People, Lenovo, Teams soltos marcavam apps legítimos).
    $marcarPorPadrao = '^Microsoft\.(BingNews|BingWeather|GetHelp|Getstarted|MicrosoftSolitaireCollection|ZuneMusic|ZuneVideo|YourPhone|WindowsFeedbackHub|MicrosoftOfficeHub|OutlookForWindows|Todos|Whiteboard|MixedReality\.Portal|PowerAutomateDesktop|MicrosoftJournal|Windows\.DevHome|GamingApp|549981C3F5F10)$|^Microsoft\.Xbox|^MicrosoftWindows\.CrossDevice$|^MicrosoftCorporationII\.MicrosoftFamily$|^Clipchamp\.Clipchamp$|^MSTeams$|^MicrosoftTeams$|Dropbox|Dolby|McAfee|Spotify|Netflix|TikTok|Facebook|Instagram|LinkedIn|Skype|Copilot|Microsoft\.Edge\.GameAssist'
    # Win32: só utilitários de fornecedor/consumo (Lenovo Vantage/Smart Connect, não "Lenovo" solto; Teams, não o Meeting Add-in)
    $fornecedorWin32 = 'McAfee|WebAdvisor|Copilot|Dropbox|^Lenovo (Vantage|Smart Connect)$|^Microsoft Teams( classic)?$|Teams Machine-Wide Installer'
    # Win32 nunca listado: redistribuíveis, runtimes, SDKs, drivers e componentes de sistema
    $ignorarWin32 = 'Redistributable|Visual C\+\+|\.NET|Windows SDK|WebView2|Microsoft Edge|Driver|Update for|Security Update|Hotfix|NVIDIA|Realtek'

    $itensLista = @()
    $vistos = @{}
    foreach ($pac in (Get-AppxPackage -AllUsers | Where-Object { -not $_.IsFramework -and -not $_.NonRemovable })) {
        if ($pac.Name -match $nucleo -or $vistos.ContainsKey($pac.Name)) { continue }
        $vistos[$pac.Name] = $true
        $marcado = [bool]($pac.Name -match $marcarPorPadrao)
        $itensLista += [pscustomobject]@{ Texto = "[App] $($pac.Name)"; Valor = [pscustomobject]@{ Tipo = 'Appx'; Nome = $pac.Name; Completo = $pac.PackageFullName }; Marcado = $marcado }
    }
    $chaves = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $win32 = Get-ItemProperty $chaves -ErrorAction SilentlyContinue | Where-Object {
        $_.DisplayName -and ($_.UninstallString -or $_.QuietUninstallString) -and
        $_.SystemComponent -ne 1 -and -not $_.ParentKeyName -and $_.DisplayName -notmatch $ignorarWin32
    }
    foreach ($p in $win32) {
        $marcado = [bool]($p.DisplayName -match $fornecedorWin32)
        $itensLista += [pscustomobject]@{ Texto = "[Programa] $($p.DisplayName) $($p.DisplayVersion)"; Valor = [pscustomobject]@{ Tipo = 'Win32'; Nome = $p.DisplayName; Desinstalar = [string]$p.UninstallString; Quieta = [string]$p.QuietUninstallString }; Marcado = $marcado }
    }
    if ($itensLista.Count -eq 0) { Write-Log -Message "Nenhum aplicativo candidato encontrado." -Type Info; return }

    $pastaRel = Get-SupremoPastaLogs
    New-Item -ItemType Directory -Force -Path $pastaRel | Out-Null
    $rel = Join-Path $pastaRel ("Bloatware_" + $env:COMPUTERNAME + '_' + (Get-Date -Format 'yyyyMMdd-HHmm') + '.txt')
    $itensLista | ForEach-Object { ('[{0}] {1}' -f ($(if ($_.Marcado) { 'sugerido' } else { '-' })), $_.Texto) } | Set-Content -LiteralPath $rel -Encoding UTF8
    Write-Log -Message "Relatório salvo em $rel" -Type Info

    if ($SomenteRelatorio) { Write-Log -Message "Modo somente relatório: nada foi removido." -Type Info; return }
    if ($Itens) {
        $escolhidos = @($itensLista | Where-Object { $Itens -contains $_.Valor.Nome })
    }
    elseif (-not [Environment]::UserInteractive) {
        Write-Log -Message "Sessão sem tela e sem -Itens: somente relatório, nada foi removido." -Type Warning
        return
    }
    else {
        $escolhidos = Show-CheckboxPicker -Titulo 'Remover aplicativos (marque os que deseja desinstalar)' -Itens $itensLista
    }
    if (-not $escolhidos) { Write-Log -Message "Nenhum aplicativo escolhido ou janela cancelada." -Type Info; return }

    foreach ($e in $escolhidos) {
        $v = $e.Valor
        if (-not $PSCmdlet.ShouldProcess($v.Nome, 'desinstalar')) { continue }
        try {
            if ($v.Tipo -eq 'Appx') {
                Get-AppxPackage -AllUsers -Name $v.Nome | Remove-AppxPackage -AllUsers -ErrorAction Stop
                Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -eq $v.Nome } | ForEach-Object {
                    Remove-AppxProvisionedPackage -Online -PackageName $_.PackageName -ErrorAction SilentlyContinue | Out-Null
                }
                Write-Log -Message "App removido: $($v.Nome)" -Type Success
            }
            else {
                # Prefere a QuietUninstallString; senão usa a UninstallString com os argumentos reais.
                if ($v.Quieta) { $cmd = Get-BloatwareUninstallCommand -Texto $v.Quieta -Silenciosa }
                else { $cmd = Get-BloatwareUninstallCommand -Texto $v.Desinstalar }
                if (-not $cmd.Tipo) { Write-Log -Message "Programa '$($v.Nome)' pulado: $($cmd.Motivo)." -Type Warning; continue }
                if ($cmd.Tipo -eq 'Exe' -and -not (Test-Path -LiteralPath $cmd.Exe)) { Write-Log -Message "Programa '$($v.Nome)' pulado: executável não encontrado ($($cmd.Exe))." -Type Warning; continue }
                $proc = Start-Process -FilePath $cmd.Exe -ArgumentList $cmd.Args -PassThru -WindowStyle Hidden
                # Limite de 15 minutos para não travar o laço se um assistente abrir
                if (-not $proc.WaitForExit(900000)) { Write-Log -Message "Programa '$($v.Nome)': desinstalador não terminou em 15 minutos; seguindo." -Type Warning; continue }
                Write-Log -Message "Programa '$($v.Nome)': código de saída $($proc.ExitCode)." -Type Info
            }
        }
        catch { Write-Log -Message "ERRO ao remover '$($v.Nome)': $($_.Exception.Message)" -Type Error }
    }
    Write-Log -Message "Remoção concluída para os itens marcados." -Type Success
}

function Invoke-UninstallReview {
    [CmdletBinding(SupportsShouldProcess = $true)]
    # Varredura de desinstalações: lista TUDO o que está instalado na máquina, com os checkboxes VAZIOS:
    #  - apps da Microsoft Store (Appx) de todas as contas, inclusive os que vêm com o notebook;
    #  - programas Win32 da máquina (HKLM) e do usuário atual (HKCU).
    # Remove em modo silencioso só o que for marcado. Componentes do Windows, runtimes, drivers e atualizações não aparecem.
    # Modo sem tela: -SomenteRelatorio só lista; -Itens remove os nomes informados sem abrir a janela.
    # Sessão não interativa sem -Itens também só gera o relatório (nunca trava esperando janela).
    param(
        [string[]]$Itens,
        [switch]$SomenteRelatorio
    )
    Write-Log -Message "Varredura de desinstalações: lendo o que está instalado..." -Type Info

    # Apps do próprio Windows e componentes que não devem ser oferecidos para remoção
    $nucleoAppx = '^(Microsoft\.Windows\.(?!DevHome)|MicrosoftWindows\.|Windows\.|Microsoft\.Store|Microsoft\.WindowsStore|Microsoft\.Desktop|Microsoft\.UI|Microsoft\.VCLibs|Microsoft\.NET|Microsoft\.SecHealthUI|Microsoft\.AAD|Microsoft\.Win32|Microsoft\.Services\.Store|Microsoft\.Xaml|Microsoft\.AsyncText|Microsoft\.Accounts|Microsoft\.Credential|Microsoft\.Bio|Microsoft\.ECApp|Microsoft\.LockApp|Microsoft\.CloudExperience|Microsoft\.Authentication|Microsoft\.Winget|Microsoft\.WindowsAppRuntime|Microsoft\.WindowsTerminal|Microsoft\.WindowsCalculator|Microsoft\.WindowsNotepad|Microsoft\.WindowsCamera|Microsoft\.Paint|Microsoft\.ScreenSketch|Microsoft\.MicrosoftEdge|NVIDIA|Realtek|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-)'
    # Programas Win32 nunca listados: redistribuíveis, runtimes, SDKs, drivers e atualizações
    $ignorarWin32 = 'Redistributable|Visual C\+\+|\.NET|Windows SDK|WebView2|Microsoft Edge|Driver|Update for|Security Update|Hotfix|NVIDIA|Realtek'
    # Marca de fabricante (apenas rótulo; nada vem marcado)
    $fabricante = 'Lenovo|Dell|HP Inc|Hewlett|ASUS|Acer|McAfee|Dropbox|Dolby|Motorola|Smart Connect|Waves|Nahimic|WebAdvisor'

    $lista = @()
    $vistos = @{}
    # Sem administrador, -AllUsers dá "Acesso negado": nesse caso lista só os apps da conta atual e avisa
    try { $todosApps = @(Get-AppxPackage -AllUsers -ErrorAction Stop) }
    catch {
        Write-Log -Message "Sem permissão para listar apps de todas as contas; listando só a conta atual (rode como administrador)." -Type Warning
        $todosApps = @(Get-AppxPackage -ErrorAction SilentlyContinue)
    }
    foreach ($pac in ($todosApps | Where-Object { -not $_.IsFramework -and -not $_.NonRemovable -and $_.SignatureKind -ne 'System' })) {
        if ($pac.Name -match $nucleoAppx -or $vistos.ContainsKey($pac.Name)) { continue }
        $vistos[$pac.Name] = $true
        $tag = if ($pac.Name -match $fabricante -or $pac.Publisher -match $fabricante) { 'Fabricante' } else { 'App da Store' }
        $lista += [pscustomobject]@{
            Ordem = "$tag|$($pac.Name)"; Marca = $tag
            Texto = "[$tag] $($pac.Name)"
            Detalhe = "$($pac.Name) $($pac.Version)"
            Valor = [pscustomobject]@{ Tipo = 'Appx'; Nome = $pac.Name; Completo = $pac.PackageFullName }
            Marcado = $false
        }
    }
    $fontes = @(
        @{ Chave = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*';              Escopo = 'Máquina' }
        @{ Chave = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; Escopo = 'Máquina' }
        @{ Chave = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*';              Escopo = 'Usuário atual' }
    )
    foreach ($f in $fontes) {
        $programas = Get-ItemProperty $f.Chave -ErrorAction SilentlyContinue | Where-Object {
            $_.DisplayName -and ($_.UninstallString -or $_.QuietUninstallString) -and
            $_.SystemComponent -ne 1 -and -not $_.ParentKeyName -and $_.DisplayName -notmatch $ignorarWin32
        }
        foreach ($p in $programas) {
            $chaveVista = "win32|$($f.Escopo)|$($p.DisplayName)"
            if ($vistos.ContainsKey($chaveVista)) { continue }
            $vistos[$chaveVista] = $true
            $tag = if ($f.Escopo -eq 'Usuário atual') { 'Usuário' } elseif ($p.DisplayName -match $fabricante -or $p.Publisher -match $fabricante) { 'Fabricante' } else { 'Programa' }
            $lista += [pscustomobject]@{
                Ordem = "$tag|$($p.DisplayName)"; Marca = $tag
                Texto = "[$tag] $($p.DisplayName) $($p.DisplayVersion)".Trim()
                Detalhe = "$($p.DisplayName) $($p.DisplayVersion) | $($p.Publisher) | $($f.Escopo)"
                Valor = [pscustomobject]@{
                    Tipo = 'Win32'; Nome = $p.DisplayName; Desinstalar = [string]$p.UninstallString; Quieta = [string]$p.QuietUninstallString
                }
                Marcado = $false
            }
        }
    }
    if ($lista.Count -eq 0) { Write-Log -Message "Nenhum aplicativo encontrado." -Type Info; return }
    $lista = @($lista | Sort-Object Ordem)

    $pastaRel = Get-SupremoPastaLogs
    New-Item -ItemType Directory -Force -Path $pastaRel | Out-Null
    $rel = Join-Path $pastaRel ('Desinstalacoes_' + $env:COMPUTERNAME + '_' + (Get-Date -Format 'yyyyMMdd-HHmm') + '.txt')
    $lista | ForEach-Object { $_.Detalhe } | Set-Content -LiteralPath $rel -Encoding UTF8
    Write-Log -Message ("{0} itens encontrados. Relatório salvo em {1}" -f $lista.Count, $rel) -Type Info

    if ($SomenteRelatorio) { Write-Log -Message "Modo somente relatório: nada foi removido." -Type Info; return }
    if ($Itens) {
        $escolhidos = @($lista | Where-Object { $Itens -contains $_.Valor.Nome })
    }
    elseif (-not [Environment]::UserInteractive) {
        Write-Log -Message "Sessão sem tela e sem -Itens: somente relatório, nada foi removido." -Type Warning
        return
    }
    else {
        $escolhidos = Show-CheckboxPicker -Titulo 'Desinstalações (marque o que deseja remover em modo silencioso)' -Itens $lista
    }
    if (-not $escolhidos) { Write-Log -Message "Nada escolhido ou janela cancelada." -Type Info; return }

    foreach ($e in $escolhidos) {
        $v = $e.Valor
        if (-not $PSCmdlet.ShouldProcess($v.Nome, 'desinstalar')) { continue }
        try {
            if ($v.Tipo -eq 'Appx') {
                Get-AppxPackage -AllUsers -Name $v.Nome | Remove-AppxPackage -AllUsers -ErrorAction Stop
                Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -eq $v.Nome } | ForEach-Object {
                    Remove-AppxProvisionedPackage -Online -PackageName $_.PackageName -ErrorAction SilentlyContinue | Out-Null
                }
                Write-Log -Message "App removido: $($v.Nome)" -Type Success
            }
            else {
                # Prefere a QuietUninstallString; senão usa a UninstallString com os argumentos reais.
                if ($v.Quieta) { $cmd = Get-BloatwareUninstallCommand -Texto $v.Quieta -Silenciosa }
                else { $cmd = Get-BloatwareUninstallCommand -Texto $v.Desinstalar }
                if (-not $cmd.Tipo) { Write-Log -Message "Programa '$($v.Nome)' pulado: $($cmd.Motivo)." -Type Warning; continue }
                if ($cmd.Tipo -eq 'Exe' -and -not (Test-Path -LiteralPath $cmd.Exe)) { Write-Log -Message "Programa '$($v.Nome)' pulado: executável não encontrado ($($cmd.Exe))." -Type Warning; continue }
                $proc = Start-Process -FilePath $cmd.Exe -ArgumentList $cmd.Args -PassThru -WindowStyle Hidden
                if (-not $proc.WaitForExit(900000)) { Write-Log -Message "Programa '$($v.Nome)': desinstalador não terminou em 15 minutos; seguindo." -Type Warning; continue }
                $ok = ($proc.ExitCode -eq 0 -or $proc.ExitCode -eq 3010)
                $tipoLog = if ($ok) { 'Success' } else { 'Warning' }
                Write-Log -Message "Programa '$($v.Nome)': código de saída $($proc.ExitCode)." -Type $tipoLog
            }
        }
        catch { Write-Log -Message "ERRO ao remover '$($v.Nome)': $($_.Exception.Message)" -Type Error }
    }
    Write-Log -Message "Desinstalações concluídas para os itens marcados." -Type Success
}

function Invoke-CleanupReview {
    [CmdletBinding(SupportsShouldProcess = $true)]
    # Varredura de limpeza: lista as áreas que costumam ocupar espaço (temporários, cache do Windows Update,
    # Windows.old, spooler etc.) com o tamanho de cada uma, e limpa só as marcadas.
    # Modo sem tela: -SomenteRelatorio só lista; -Itens limpa os Ids informados sem abrir a janela.
    # Sessão não interativa sem -Itens também só gera o relatório (nunca trava esperando janela).
    param(
        [string[]]$Itens,
        [switch]$SomenteRelatorio
    )
    Write-Log -Message "Varredura de limpeza: medindo as áreas..." -Type Info

    # Soma o tamanho de uma pasta (0 se não existir ou sem acesso)
    $medir = {
        param([string]$Caminho)
        if (-not $Caminho -or -not (Test-Path -LiteralPath $Caminho)) { return [int64]0 }
        $s = (Get-ChildItem -LiteralPath $Caminho -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
        if ($s) { return [int64]$s } else { return [int64]0 }
    }
    $formatar = {
        param([int64]$Bytes)
        if ($Bytes -ge 1GB) { return ('{0:N2} GB' -f ($Bytes / 1GB)) }
        if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
        return ('{0:N0} KB' -f ($Bytes / 1KB))
    }

    $win = $env:SystemRoot
    # Id estável (usado em -Itens), rótulo, pasta medida e ação. Em ação com função própria,
    # a função existente faz a limpeza (com seus cuidados); nas demais esvazia-se o conteúdo da pasta.
    $areas = @(
        @{ Id = 'TempUsuario';   Rotulo = 'Temporários do usuário (TEMP)';          Pasta = $env:TEMP;                                  Funcao = $null }
        @{ Id = 'TempWindows';   Rotulo = 'Temporários do Windows (Windows\Temp)';  Pasta = (Join-Path $win 'Temp');                    Funcao = $null }
        @{ Id = 'Prefetch';      Rotulo = 'Prefetch (cache de programas)';           Pasta = (Join-Path $win 'Prefetch');                Funcao = 'Clear-Prefetch' }
        @{ Id = 'CacheWU';       Rotulo = 'Cache do Windows Update (downloads)';     Pasta = (Join-Path $win 'SoftwareDistribution\Download'); Funcao = 'Clear-WUCache' }
        @{ Id = 'RelatoriosWER'; Rotulo = 'Relatórios de erro do Windows (WER)';     Pasta = (Join-Path $env:ProgramData 'Microsoft\Windows\WER'); Funcao = $null }
        @{ Id = 'Spooler';       Rotulo = 'Fila do spooler de impressão';            Pasta = (Join-Path $win 'System32\spool\PRINTERS'); Funcao = 'Clear-PrintSpooler' }
        @{ Id = 'WindowsOld';    Rotulo = 'Windows.old (instalação anterior)';       Pasta = (Join-Path $env:SystemDrive '\Windows.old'); Funcao = 'Remove-WindowsOld' }
    )
    $itensLista = @()
    foreach ($a in $areas) {
        $existe = $a.Pasta -and (Test-Path -LiteralPath $a.Pasta)
        if (-not $existe) { continue }
        $bytes = & $medir $a.Pasta
        $itensLista += [pscustomobject]@{
            Texto   = ('[Limpeza] {0}  ({1})' -f $a.Rotulo, (& $formatar $bytes))
            Valor   = [pscustomobject]@{ Tipo = 'Limpeza'; Nome = $a.Id; Rotulo = $a.Rotulo; Pasta = $a.Pasta; Funcao = $a.Funcao; Bytes = $bytes }
            Marcado = $false
        }
    }
    if ($itensLista.Count -eq 0) { Write-Log -Message "Nada encontrado para limpar." -Type Info; return }

    $pastaRel = Get-SupremoPastaLogs
    New-Item -ItemType Directory -Force -Path $pastaRel | Out-Null
    $rel = Join-Path $pastaRel ("Limpeza_" + $env:COMPUTERNAME + '_' + (Get-Date -Format 'yyyyMMdd-HHmm') + '.txt')
    $itensLista | ForEach-Object { $_.Texto } | Set-Content -LiteralPath $rel -Encoding UTF8
    $itensLista | ForEach-Object { Write-Log -Message $_.Texto -Type Info }
    Write-Log -Message "Relatório salvo em $rel" -Type Info

    if ($SomenteRelatorio) { Write-Log -Message "Modo somente relatório: nada foi removido." -Type Info; return }
    if ($Itens) {
        $escolhidos = @($itensLista | Where-Object { $Itens -contains $_.Valor.Nome })
    }
    elseif (-not [Environment]::UserInteractive) {
        Write-Log -Message "Sessão sem tela e sem -Itens: somente relatório, nada foi removido." -Type Warning
        return
    }
    else {
        $escolhidos = Show-CheckboxPicker -Titulo 'Limpeza (marque o que deseja limpar)' -Itens $itensLista
    }
    if (-not $escolhidos) { Write-Log -Message "Nada escolhido ou janela cancelada." -Type Info; return }

    $liberado = [int64]0
    foreach ($e in $escolhidos) {
        $v = $e.Valor
        if (-not $PSCmdlet.ShouldProcess($v.Rotulo, 'limpar')) { continue }
        try {
            if ($v.Funcao) {
                & $v.Funcao
            }
            else {
                Get-ChildItem -LiteralPath $v.Pasta -Force -ErrorAction SilentlyContinue |
                    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
            }
            $liberado += $v.Bytes
            Write-Log -Message "Limpo: $($v.Rotulo)" -Type Success
        }
        catch { Write-Log -Message "ERRO ao limpar '$($v.Rotulo)': $($_.Exception.Message)" -Type Error }
    }
    Write-Log -Message "Limpeza concluída. Espaço estimado liberado: $(& $formatar $liberado)." -Type Success
}

function Install-NetworkPrinters {
    [CmdletBinding(SupportsShouldProcess = $true)]
    # Filas da unidade 2: TCP/IP porta 9100, com os nomes que já existem nas máquinas da U2.
    # Os pacotes de driver (INF) ficam em $PastaDrivers, em subpastas L3250, C5810 e Samsung.
    param([string]$PastaDrivers = (Join-Path (Get-CmsPastaTecnologia) 'Drivers'))
    Write-Log -Message "Instalando impressoras da unidade 2..." -Type Info
    $impressoras = @(
        @{ Fila = 'EPSON-MUNDO2';   Driver = 'EPSON WF-C5810 Series';                            Ip = '172.17.40.157'; Pacote = 'C5810';   Inf = 'E1WF1BQE.INF' }
        @{ Fila = 'EpsonMundo2';    Driver = 'EPSON L3250 Series';                               Ip = '172.17.40.26';  Pacote = 'L3250';   Inf = 'e_wf1ywe.inf' }
        @{ Fila = 'Samsung Mundo2'; Driver = 'Samsung M337x 387x 407x Series PCL6 Class Driver'; Ip = '172.17.40.25';  Pacote = 'Samsung'; Inf = 'prnsacl1.inf' }
        # Unidade 1 (padrão antigo dos notebooks da U1): mesmo critério, porta TCP/IP 9100 no IP
        @{ Fila = 'U1 Epson L3250';        Driver = 'EPSON L3250 Series';                              Ip = '172.16.40.37'; Pacote = 'L3250';   Inf = 'e_wf1ywe.inf' }
        @{ Fila = 'U1 Epson WF-C5810';     Driver = 'EPSON WF-C5810 Series';                           Ip = '172.16.40.67'; Pacote = 'C5810';   Inf = 'E1WF1BQE.INF' }
        @{ Fila = 'U1 Samsung M4070';      Driver = 'Samsung M337x 387x 407x Series PCL6 Class Driver'; Ip = '172.16.40.40'; Pacote = 'Samsung'; Inf = 'prnsacl1.inf' }
        @{ Fila = 'U1 HP M506 Financeiro'; Driver = 'HP LaserJet M506 PCL 6';                          Ip = '172.16.40.61'; Pacote = 'HPM506';  Inf = '' }
    )
    if (-not (Test-Path -LiteralPath $PastaDrivers)) {
        Write-Log -Message "Pasta de drivers inacessível: $PastaDrivers. Só filas com driver já instalado serão configuradas." -Type Warning
    }
    foreach ($i in $impressoras) {
        if (-not $PSCmdlet.ShouldProcess($i.Fila, 'instalar impressora')) { continue }
        try {
            if ($i.Driver -notin (Get-PrinterDriver).Name) {
                # Sem INF informado e sem driver instalado (ex.: HP M506): não há o que instalar, pula a fila
                if (-not $i.Inf) {
                    Write-Log -Message "Fila '$($i.Fila)' pulada: driver '$($i.Driver)' não está instalado e não há INF configurado." -Type Warning
                    continue
                }
                $inf = Join-Path $PastaDrivers "$($i.Pacote)\$($i.Inf)"
                if (-not (Test-Path -LiteralPath $inf -PathType Leaf)) { Write-Log -Message "Pacote ausente: $inf (driver '$($i.Driver)' não instalado)." -Type Warning; continue }
                $saida = pnputil /add-driver $inf /install 2>&1
                # 0 = ok; 3010 = ok, exige reinício
                if ($LASTEXITCODE -notin 0, 3010) { throw "pnputil falhou (código $LASTEXITCODE): $($saida | Select-Object -Last 1)" }
                Add-PrinterDriver -Name $i.Driver -ErrorAction Stop
            }
            if (-not (Get-PrinterPort -Name $i.Ip -ErrorAction SilentlyContinue)) {
                Add-PrinterPort -Name $i.Ip -PrinterHostAddress $i.Ip -PortNumber 9100 -ErrorAction Stop
            }
            if (Get-Printer -Name $i.Fila -ErrorAction SilentlyContinue) {
                Set-Printer -Name $i.Fila -DriverName $i.Driver -PortName $i.Ip -ErrorAction Stop
            } else {
                Add-Printer -Name $i.Fila -DriverName $i.Driver -PortName $i.Ip -ErrorAction Stop
            }
            Write-Log -Message "Impressora $($i.Fila) pronta em $($i.Ip)." -Type Success
        }
        catch { Write-Log -Message "ERRO na impressora $($i.Fila): $($_.Exception.Message)" -Type Error }
    }
}

function Reset-GoogleDriveDesktop {
    # Reset completo do Google Drive Desktop (Drive File Stream): encerra o processo,
    # remove cache/configurações/contas conectadas localmente e reabre pra novo login.
    # NÃO apaga nada da nuvem; arquivos locais só marcados "disponível offline" (cache) são removidos.
    # ConfirmImpact=High: pede confirmação por padrão (menu texto e GUI), como Remove-DuplicateFiles.
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param()

    Write-Log "Iniciando reset completo do Google Drive Desktop..." -Type Info

    if (-not $PSCmdlet.ShouldProcess("Google Drive Desktop (todas as contas locais)", "resetar (encerrar, apagar cache/configuração e reabrir)")) {
        return
    }

    try {
        # --- 1) Localizar o executável antes de apagar a configuração ---
        # Cobre tanto o nome antigo da pasta de instalação ("Drive File Stream") quanto
        # o atual ("Google Drive"), já que o Google renomeou o produto ao longo do tempo.
        $candidatosExecutavel = @(
            "$env:ProgramFiles\Google\Drive File Stream\*\GoogleDriveFS.exe",
            "${env:ProgramFiles(x86)}\Google\Drive File Stream\*\GoogleDriveFS.exe",
            "$env:ProgramFiles\Google\Drive\*\GoogleDriveFS.exe",
            "$env:LOCALAPPDATA\Google\DriveFS\GoogleDriveFS.exe"
        )

        $executavelDrive = foreach ($padrao in $candidatosExecutavel) {
            Get-ChildItem -Path $padrao -File -ErrorAction SilentlyContinue |
                Sort-Object { try { [version]$_.Directory.Name } catch { [version]'0.0' } } -Descending |
                Select-Object -First 1 -ExpandProperty FullName
            if ($executavelDrive) { break }
        }
        $executavelDrive = $executavelDrive | Select-Object -First 1

        # --- 2) Encerrar o Google Drive ---
        Write-Log "Encerrando o processo GoogleDriveFS..." -Type Info
        if (-not (Test-ModoSimulacao)) {
            Get-Process -Name 'GoogleDriveFS' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            & taskkill.exe /F /IM GoogleDriveFS.exe 2>$null | Out-Null

            $limite = (Get-Date).AddSeconds(15)
            while ((Get-Process -Name 'GoogleDriveFS' -ErrorAction SilentlyContinue) -and (Get-Date) -lt $limite) {
                Start-Sleep -Milliseconds 500
            }
            if (Get-Process -Name 'GoogleDriveFS' -ErrorAction SilentlyContinue) {
                throw 'Não foi possível encerrar completamente o Google Drive.'
            }
        } else {
            Write-Log "Modo WhatIf: o processo GoogleDriveFS seria encerrado." -Type Debug
        }

        # --- 3) Validar (allowlist) os caminhos antes de remover — só pastas DriveFS
        #        dentro de LocalAppData/AppData do usuário atual, nunca um caminho arbitrário ---
        $pastaLocalAppData = [System.IO.Path]::GetFullPath($env:LOCALAPPDATA)
        $pastaAppData = [System.IO.Path]::GetFullPath($env:APPDATA)

        $pastasDrive = @(
            (Join-Path $env:LOCALAPPDATA 'Google\DriveFS')
            (Join-Path $env:APPDATA 'Google\DriveFS')
        ) | Select-Object -Unique

        foreach ($pasta in $pastasDrive) {
            $caminhoCompleto = [System.IO.Path]::GetFullPath($pasta)
            $localPermitido = $caminhoCompleto.StartsWith($pastaLocalAppData, [System.StringComparison]::OrdinalIgnoreCase) -or
                               $caminhoCompleto.StartsWith($pastaAppData, [System.StringComparison]::OrdinalIgnoreCase)
            $finalCorreto = $caminhoCompleto.EndsWith('\Google\DriveFS', [System.StringComparison]::OrdinalIgnoreCase)

            if (-not $localPermitido -or -not $finalCorreto) {
                throw "Caminho recusado por segurança: $caminhoCompleto"
            }
        }

        # --- 4) Remover cache, configurações e contas conectadas ---
        Write-Log "Removendo contas, configurações e cache local do Google Drive..." -Type Info
        foreach ($pasta in $pastasDrive) {
            if (Test-Path -LiteralPath $pasta) {
                if (-not (Test-ModoSimulacao)) {
                    Write-Log "Removendo: $pasta" -Type Debug
                    Remove-Item -LiteralPath $pasta -Recurse -Force -ErrorAction Stop
                } else {
                    Write-Log "Modo WhatIf: '$pasta' seria removida." -Type Debug
                }
            }
        }

        # --- 5) Limpar preferências no registro ---
        $chaveRegistro = 'HKCU:\Software\Google\DriveFS'
        if (Test-Path -LiteralPath $chaveRegistro) {
            if (-not (Test-ModoSimulacao)) {
                Remove-Item -LiteralPath $chaveRegistro -Recurse -Force -ErrorAction Stop
                Write-Log "Chave de registro '$chaveRegistro' removida." -Type Debug
            } else {
                Write-Log "Modo WhatIf: chave de registro '$chaveRegistro' seria removida." -Type Debug
            }
        }

        # --- 6) Reabrir o Google Drive pra novo login ---
        if (-not $executavelDrive -or -not (Test-Path -LiteralPath $executavelDrive)) {
            $executavelDrive = Get-ChildItem -Path "$env:ProgramFiles\Google\Drive*\*\GoogleDriveFS.exe" -File -ErrorAction SilentlyContinue |
                Sort-Object { try { [version]$_.Directory.Name } catch { [version]'0.0' } } -Descending |
                Select-Object -First 1 -ExpandProperty FullName
        }

        if ($executavelDrive -and (Test-Path -LiteralPath $executavelDrive)) {
            if (-not (Test-ModoSimulacao)) {
                Start-Process -FilePath $executavelDrive
                Write-Log "Reset concluído. Google Drive reaberto — faça login novamente pelas contas desejadas." -Type Success
            } else {
                Write-Log "Modo WhatIf: Google Drive seria reaberto ('$executavelDrive')." -Type Debug
            }
        } else {
            Write-Log "Reset concluído, mas o executável do Google Drive não foi localizado. Abra manualmente pelo menu Iniciar." -Type Warning
        }
    } catch {
        Write-Log "ERRO ao resetar o Google Drive Desktop: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
        Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
    }
}


function Invoke-All-NetworkAdvanced {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Iniciando todas as otimizações e configurações de rede avançadas..." -Type Info
    $activity = "Otimizações de Rede Avançadas"

    if ($PSCmdlet.ShouldProcess("todas as otimizações de rede", "executar")) {
        Grant-WriteProgress -Activity $activity -Status "Limpando DNS..." -PercentComplete 10
        Write-Log "Chamando Clear-DNS..." -Type Info
        if (-not (Test-ModoSimulacao)) { Clear-DNS }

        Grant-WriteProgress -Activity $activity -Status "Otimizando desempenho de rede..." -PercentComplete 30
        Write-Log "Chamando Optimize-NetworkPerformance..." -Type Info
        Optimize-NetworkPerformance -WhatIf:(Test-ModoSimulacao)

        Grant-WriteProgress -Activity $activity -Status "Configurando DNS para Google/Cloudflare..." -PercentComplete 50
        Write-Log "Chamando Set-DnsGoogleCloudflare..." -Type Info
        Set-DnsGoogleCloudflare -WhatIf:(Test-ModoSimulacao)

        Grant-WriteProgress -Activity $activity -Status "Testando velocidade da internet..." -PercentComplete 70
        Write-Log "Chamando Test-InternetSpeed..." -Type Info
        Test-InternetSpeed -WhatIf:(Test-ModoSimulacao)

        Grant-WriteProgress -Activity $activity -Status "Limpando ARP cache..." -PercentComplete 90
        Write-Log "Chamando Clear-ARP..." -Type Info
        if (-not (Test-ModoSimulacao)) { Clear-ARP }

        Write-Log "Todas as otimizações e configurações de rede avançadas concluídas." -Type Success
        Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
    }
}

function Set-DnsGoogleCloudflare {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Configurando DNS para Cloudflare (1.1.1.1) e Google (8.8.8.8)..." -Type Info
    $activity = "Configuração de DNS"

    if ($PSCmdlet.ShouldProcess("servidores DNS", "definir para Cloudflare e Google")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Obtendo adaptadores de rede..." -PercentComplete 20
            # Só adaptador ativo (Up) com IPv4 e gateway, não virtual (Hyper-V, VPN, Bluetooth...) e fora de rede de domínio
            $netIPConfigurations = @(Get-NetIPConfiguration | Where-Object {
                $_.IPv4Address -and $_.IPv4DefaultGateway -and
                $_.NetAdapter -and $_.NetAdapter.Status -eq 'Up' -and -not $_.NetAdapter.Virtual -and
                $_.NetAdapter.InterfaceDescription -notmatch 'Hyper-V|VPN|TAP|Virtual|VMware|VirtualBox|Bluetooth' -and
                $_.InterfaceAlias -notmatch 'Loopback|Bluetooth|vEthernet' -and
                (-not $_.NetProfile -or $_.NetProfile.NetworkCategory -ne 'DomainAuthenticated')
            })
            if (-not $netIPConfigurations) {
                Write-Log "Nenhum adaptador físico ativo com gateway (fora de domínio) encontrado para configurar DNS." -Type Warning
                return
            }
            $bkpDns = Get-SupremoBackupDns

            $totalAdapters = $netIPConfigurations.Count
            $currentAdapter = 0

            foreach ($config in $netIPConfigurations) {
                if (-not $config.InterfaceAlias) {
                    Write-Log "AVISO: Adaptador encontrado sem InterfaceAlias. Pulando este adaptador." -Type Warning
                    continue
                }

                $currentAdapter++
                $percentComplete = 20 + (($currentAdapter / $totalAdapters) * 70)
                Grant-WriteProgress -Activity $activity -Status "Configurando DNS para adaptador: $($config.InterfaceAlias)..." -PercentComplete $percentComplete
                Write-Log "Configurando DNS para adaptador $($config.InterfaceAlias)." -Type Info

                try {
                    if (-not (Test-ModoSimulacao)) {
                        # Guarda o DNS atual (reversão: Set-DnsClientServerAddress -InterfaceAlias <nome> -ServerAddresses <antigos> ou -ResetServerAddresses)
                        $dnsAtual = Get-DnsClientServerAddress -InterfaceAlias $config.InterfaceAlias -AddressFamily IPv4 -ErrorAction Stop
                        if (-not (Test-Path -LiteralPath (Get-SupremoPastaLogs))) { New-Item -ItemType Directory -Path (Get-SupremoPastaLogs) -Force -ErrorAction Stop | Out-Null }
                        $registroDns = [pscustomobject]@{
                            Data           = (Get-Date).ToString('s')
                            InterfaceAlias = $config.InterfaceAlias
                            ServerAddresses = @($dnsAtual.ServerAddresses)
                        }
                        Add-Content -LiteralPath $bkpDns -Value ($registroDns | ConvertTo-Json -Compress) -Encoding UTF8 -ErrorAction Stop
                        Write-Log "DNS anterior de $($config.InterfaceAlias) guardado em $bkpDns ($(@($dnsAtual.ServerAddresses) -join ', '))." -Type Info
                        Set-DnsClientServerAddress -InterfaceAlias $config.InterfaceAlias -ServerAddresses ("1.1.1.1","8.8.8.8") -ErrorAction Stop
                        Write-Log "DNS configurado com sucesso para $($config.InterfaceAlias)." -Type Success
                    } else {
                        Write-Log "Modo WhatIf: DNS seria configurado para '1.1.1.1','8.8.8.8' no adaptador $($config.InterfaceAlias)." -Type Debug
                    }
                } catch {
                    Write-Log "ERRO ao configurar DNS para $($config.InterfaceAlias): $($_.Exception.Message)" -Type Error
                    Write-Log "Detalhes do Erro na configuração do adaptador: $($_.Exception.ToString())" -Type Error
                }
            }
            Write-Log "DNS configurado para Cloudflare/Google em todos os adaptadores aplicáveis." -Type Success
        } catch {
            Write-Log "ERRO GERAL ao configurar DNS: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro na função Set-DnsGoogleCloudflare: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Test-InternetSpeed {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Iniciando teste de velocidade de internet..." -Type Info
    $activity = "Teste de Velocidade de Internet"

    if ($PSCmdlet.ShouldProcess("velocidade da internet", "testar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Verificando instalação do Winget..." -PercentComplete 10
            if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
                Write-Log "Winget não está disponível neste sistema. Não é possível instalar o Speedtest CLI." -Type Error
                Write-Log "Por favor, instale o Winget para usar esta função ou instale o Speedtest CLI manualmente." -Type Info
                return
            }

            Grant-WriteProgress -Activity $activity -Status "Verificando instalação do Speedtest CLI..." -PercentComplete 30
            if (-not (Get-Command speedtest -ErrorAction SilentlyContinue)) {
                Write-Log "Speedtest CLI não encontrado. Tentando instalar via Winget..." -Type Info
                if (-not (Test-ModoSimulacao)) {
                    Write-Log "Instalando Ookla.Speedtest.CLI..." -Type Info
                    # Executável nativo: nunca passar -ErrorAction como argumento; checar $LASTEXITCODE
                    winget install --id Ookla.Speedtest.CLI -e --accept-package-agreements --accept-source-agreements | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw "winget falhou ao instalar Ookla.Speedtest.CLI (código $LASTEXITCODE)." }
                    # Atualiza o PATH da sessão para enxergar o speedtest recém-instalado
                    $env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')
                    if (-not (Get-Command speedtest -ErrorAction SilentlyContinue)) { throw "Ookla.Speedtest.CLI instalado, mas 'speedtest' não foi encontrado no PATH." }
                    Write-Log "Ookla.Speedtest.CLI instalado com sucesso." -Type Success
                } else {
                    Write-Log "Modo WhatIf: Ookla.Speedtest.CLI seria instalado via Winget." -Type Debug
                }
            } else {
                Write-Log "Speedtest CLI já está instalado." -Type Info
            }

            Grant-WriteProgress -Activity $activity -Status "Executando teste de velocidade..." -PercentComplete 70
            Write-Log "Executando comando 'speedtest'. Isso pode demorar um pouco..." -Type Info
            if (-not (Test-ModoSimulacao)) {
                # Roda como job com tempo limite de 180 s; licença e GDPR aceitas para não travar esperando entrada
                $exeSpeed = (Get-Command speedtest -ErrorAction Stop).Source
                $jobSpeed = Start-Job -ScriptBlock {
                    param($exe)
                    $o = & $exe --accept-license --accept-gdpr 2>&1
                    [pscustomobject]@{ Saida = @($o | ForEach-Object { "$_" }); Codigo = $LASTEXITCODE }
                } -ArgumentList $exeSpeed
                if (-not (Wait-Job -Job $jobSpeed -Timeout 180)) {
                    Stop-Job -Job $jobSpeed
                    Remove-Job -Job $jobSpeed -Force
                    throw "speedtest excedeu o tempo limite de 180 segundos."
                }
                $resSpeed = Receive-Job -Job $jobSpeed
                Remove-Job -Job $jobSpeed -Force
                foreach ($linhaSpeed in $resSpeed.Saida) { Write-Log "$linhaSpeed" -Type Info }
                if ($resSpeed.Codigo -ne 0) { throw "speedtest terminou com código $($resSpeed.Codigo)." }
                Write-Log "Teste de velocidade concluído." -Type Success
            } else {
                Write-Log "Modo WhatIf: Comando 'speedtest' seria executado." -Type Debug
            }
        } catch {
            Write-Log "ERRO ao testar velocidade de internet: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Optimize-NetworkPerformance {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Iniciando otimização de desempenho da rede..." -Type Info
    $activity = "Otimização de Desempenho da Rede"

    if ($PSCmdlet.ShouldProcess("configurações de rede", "otimizar")) {
        try {
            # Auto-Tuning e provedor de congestionamento TCP ficam no padrão do Windows (não são alterados).
            Grant-WriteProgress -Activity $activity -Status "Habilitando RSS (Receive Side Scaling) para multi-core NICs." -PercentComplete 30
            Write-Log "Habilitando RSS (Receive Side Scaling)..." -Type Info
            try {
                if (-not (Test-ModoSimulacao)) {
                    & netsh int tcp set global rss=enabled
                    if ($LASTEXITCODE -ne 0) { throw "Falha ao habilitar RSS." }
                    Write-Log "RSS habilitado." -Type Success
                } else {
                    Write-Log "Modo WhatIf: RSS seria habilitado." -Type Debug
                }
            } catch {
                Write-Log "Falha ao habilitar RSS: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Warning
            }

            # Ajustes de registro que ainda têm efeito (erro visível; o log só diz sucesso se aplicou).
            Grant-WriteProgress -Activity $activity -Status "Aplicando ajustes de registro para otimização de rede..." -PercentComplete 70
            Write-Log "Aplicando ajustes de registro para otimização de rede..." -Type Info
            $networkRegTweaks = @{
                "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" = @{
                    "EnablePMTUDiscovery" = 1; # Habilita Descoberta de PMTU
                    "DefaultTTL" = 64;         # Time To Live
                };
                "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" = @{
                    "DisableBandwidthThrottling" = 1; # Desabilita limitação de banda
                };
            }
            $falhasReg = 0
            $aplicadosReg = 0
            foreach ($path in $networkRegTweaks.Keys) {
                Write-Log "Processando chave de registro: $path" -Type Debug
                foreach ($name in $networkRegTweaks[$path].Keys) {
                    $value = $networkRegTweaks[$path][$name]
                    if ((Test-ModoSimulacao)) {
                        Write-Log "Modo WhatIf: Registro '$path\$name' seria definido para '$value'." -Type Debug
                        continue
                    }
                    try {
                        if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force -ErrorAction Stop | Out-Null }
                        Set-ItemProperty -Path $path -Name $name -Value $value -Force -ErrorAction Stop
                        $aplicadosReg++
                        Write-Log "Registro '$path\$name' definido para '$value'." -Type Debug
                    } catch {
                        $falhasReg++
                        Write-Log "Falha ao definir '$path\$name': $(Update-SystemErrorMessage $_.Exception.Message)" -Type Warning
                    }
                }
            }
            if ((Test-ModoSimulacao)) {
                Write-Log "Modo WhatIf: nenhum ajuste de registro foi aplicado." -Type Debug
            } elseif ($falhasReg -eq 0) {
                Write-Log "Ajustes de registro de rede aplicados ($aplicadosReg)." -Type Success
            } else {
                Write-Log "Ajustes de registro de rede: $aplicadosReg aplicado(s), $falhasReg falha(s)." -Type Warning
            }
            Write-Log "Otimização de desempenho da rede concluída." -Type Success
            Write-Log "Otimizações de rede aplicadas. Um reinício pode ser necessário para algumas alterações terem efeito completo." -Type Warning

        } catch {
            Write-Log "ERRO GERAL durante a otimização de desempenho da rede: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Disable-IPv6 {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param()
    Write-Log "Iniciando desabilitação do IPv6..." -Type Info
    $activity = "Desabilitar IPv6"
    if ($PSCmdlet.ShouldProcess("IPv6", "desabilitar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Criando/modificando entrada de registro para IPv6..." -PercentComplete 50
            Write-Log "Criando ou modificando a entrada de registro 'DisabledComponents' para desabilitar IPv6." -Type Info
            if (-not (Test-ModoSimulacao)) {
                $chaveIpv6 = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters"
                # Guarda o valor anterior (ou AUSENTE) para o Restore-DefaultIPv6.
                # Não sobrescreve um backup já existente, para não perder o original em execuções repetidas.
                $bkpIpv6 = Get-SupremoBackupIPv6
                if (-not (Test-Path -LiteralPath $bkpIpv6)) {
                    $propAnterior = Get-ItemProperty -Path $chaveIpv6 -Name "DisabledComponents" -ErrorAction SilentlyContinue
                    $valorAnterior = 'AUSENTE'
                    if ($propAnterior) { $valorAnterior = [string]$propAnterior.DisabledComponents }
                    if (-not (Test-Path -LiteralPath (Get-SupremoPastaLogs))) { New-Item -ItemType Directory -Path (Get-SupremoPastaLogs) -Force -ErrorAction Stop | Out-Null }
                    Set-Content -LiteralPath $bkpIpv6 -Value $valorAnterior -Encoding ASCII -ErrorAction Stop
                    Write-Log "Valor anterior de DisabledComponents guardado em $bkpIpv6 ($valorAnterior)." -Type Info
                }
                # O valor 0xFF desabilita todos os componentes IPv6 (incluindo túnel)
                New-ItemProperty -Path $chaveIpv6 -Name "DisabledComponents" -PropertyType DWord -Value 0xFF -Force -ErrorAction Stop | Out-Null
                Write-Log "IPv6 desativado com sucesso. Um reinício é necessário para aplicar a alteração." -Type Success
            } else {
                Write-Log "Modo WhatIf: IPv6 seria desativado via registro. Um reinício seria necessário." -Type Debug
            }
        } catch {
            Write-Log "ERRO ao desativar IPv6: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Clear-DNS {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Iniciando limpeza de cache DNS..." -Type Info
    $activity = "Limpeza de Cache DNS"
    if ($PSCmdlet.ShouldProcess("cache DNS", "limpar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Executando 'ipconfig /flushdns'..." -PercentComplete 50
            Write-Log "Executando 'ipconfig /flushdns'..." -Type Info
            if (-not (Test-ModoSimulacao)) {
                $process = Start-Process -FilePath "ipconfig.exe" -ArgumentList "/flushdns" -WindowStyle Hidden -Wait -PassThru
                if ($process.ExitCode -ne 0) {
                    throw "Comando ipconfig /flushdns falhou com código de saída $($process.ExitCode)."
                }
            } else {
                Write-Log "Modo WhatIf: 'ipconfig /flushdns' seria executado." -Type Debug
            }
            Write-Log "Cache DNS limpo." -Type Success
        } catch {
            Write-Log "ERRO ao limpar cache DNS: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Clear-ARP {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Iniciando limpeza de cache ARP..." -Type Info
    $activity = "Limpeza de Cache ARP"
    if ($PSCmdlet.ShouldProcess("cache ARP", "limpar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Executando 'netsh interface ip delete arpcache'..." -PercentComplete 50
            Write-Log "Executando 'netsh interface ip delete arpcache'..." -Type Info
            if (-not (Test-ModoSimulacao)) {
                $process = Start-Process -FilePath "netsh.exe" -ArgumentList "interface ip delete arpcache" -WindowStyle Hidden -Wait -PassThru
                if ($process.ExitCode -ne 0) {
                    throw "Comando netsh interface ip delete arpcache falhou com código de saída $($process.ExitCode)."
                }
            } else {
                Write-Log "Modo WhatIf: 'netsh interface ip delete arpcache' seria executado." -Type Debug
            }
            Write-Log "Cache ARP limpo." -Type Success
        } catch {
            Write-Log "ERRO ao limpar cache ARP: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

#endregion

#region → FUNÇÕES DE DIAGNÓSTICO E INFORMAÇÕES (AJUSTADAS)

function Show-SystemInfo {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Exibindo informações do sistema..." -Type Info
    $activity = "Coletando Informações do Sistema"

    if ($PSCmdlet.ShouldProcess("informações do sistema", "exibir")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Coletando dados..." -PercentComplete 50
            if (-not (Test-ModoSimulacao)) {
                systeminfo | Out-Host
                Write-Log "Informações do sistema exibidas." -Type Success
            } else {
                Write-Log "Modo WhatIf: Informações do sistema seriam exibidas usando 'systeminfo'." -Type Debug
            }
        } catch {
            Write-Log "ERRO ao exibir informações do sistema: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Show-DiskUsage {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Exibindo uso do disco..." -Type Info
    $activity = "Coletando Uso do Disco"

    if ($PSCmdlet.ShouldProcess("uso do disco", "exibir")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Coletando dados de volume..." -PercentComplete 50
            if (-not (Test-ModoSimulacao)) {
                Get-Volume | Select-Object DriveLetter, FileSystemLabel, @{Name="Size(GB)";Expression={[math]::Round($_.Size/1GB,2)}}, @{Name="Free(GB)";Expression={[math]::Round($_.SizeRemaining/1GB,2)}} | Format-Table -AutoSize | Out-Host
                Write-Log "Uso do disco exibido." -Type Success
            } else {
                Write-Log "Modo WhatIf: Uso do disco seria exibido." -Type Debug
            }
        } catch {
            Write-Log "ERRO ao exibir uso do disco: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Show-NetworkInfo {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Exibindo informações de rede..." -Type Info
    $activity = "Coletando Informações de Rede"

    if ($PSCmdlet.ShouldProcess("informações de rede", "exibir")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Coletando configuração IP..." -PercentComplete 30
            if (-not (Test-ModoSimulacao)) {
                ipconfig /all | Out-Host
                Write-Log "Informações de ipconfig exibidas." -Type Debug
            } else {
                Write-Log "Modo WhatIf: 'ipconfig /all' seria executado." -Type Debug
            }

            Grant-WriteProgress -Activity $activity -Status "Coletando detalhes de interface..." -PercentComplete 70
            if (-not (Test-ModoSimulacao)) {
                Get-NetIPConfiguration | Select-Object InterfaceAlias, IPv4Address, IPv4DefaultGateway, DNSServer | Format-Table -AutoSize | Out-Host
                Write-Log "Detalhes de Get-NetIPConfiguration exibidos." -Type Debug
            } else {
                Write-Log "Modo WhatIf: 'Get-NetIPConfiguration' seria executado." -Type Debug
            }

            Write-Log "Informações de rede exibidas." -Type Success
        } catch {
            Write-Log "ERRO ao exibir informações de rede: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Invoke-All-DiagnosticsAdvanced {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Iniciando todas as funções avançadas de diagnóstico e informações..." -Type Info
    $activity = "Diagnóstico Avançado"
    $etapas = @(
        @{ Funcao = 'Show-SystemInfo';     Status = "Exibindo informações do sistema...";    Percentual = 10 }
        @{ Funcao = 'Show-DiskUsage';      Status = "Exibindo uso do disco...";              Percentual = 25 }
        @{ Funcao = 'Show-NetworkInfo';    Status = "Exibindo informações de rede...";       Percentual = 40 }
        @{ Funcao = 'Invoke-SFC-Scan';     Status = "Executando verificação SFC...";         Percentual = 55 }
        @{ Funcao = 'Invoke-DISM-Scan';    Status = "Executando verificação DISM...";        Percentual = 70 }
        @{ Funcao = 'Test-SMART-Drives';   Status = "Testando saúde dos discos (SMART)..."; Percentual = 85 }
        @{ Funcao = 'Test-Memory';         Status = "Agendando teste de memória...";         Percentual = 95 }
    )

    if ($PSCmdlet.ShouldProcess("todas as funções de diagnóstico", "executar")) {
        try {
            foreach ($etapa in $etapas) {
                Grant-WriteProgress -Activity $activity -Status $etapa.Status -PercentComplete $etapa.Percentual
                Write-Log "Chamando $($etapa.Funcao)..." -Type Info
                & $etapa.Funcao -WhatIf:(Test-ModoSimulacao)
            }

            Write-Log "Todas as funções avançadas de diagnóstico e informações concluídas." -Type Success

        } catch {
            Write-Log "ERRO GERAL durante a execução dos diagnósticos avançados: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Invoke-SFC-Scan {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Iniciando verificação SFC (System File Checker)..." -Type Info
    $activity = "Verificação SFC"

    if ($PSCmdlet.ShouldProcess("verificação SFC", "executar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Iniciando 'sfc /scannow'. Isso pode levar um tempo..." -PercentComplete 20
            Write-Log "Executando 'sfc /scannow' para verificar e reparar arquivos de sistema." -Type Info
            if (-not (Test-ModoSimulacao)) {
                # SFC requer privilégios de administrador
                $sfcResult = sfc /scannow 2>&1
                $sfcResult | Out-Host
                Write-Log "Verificação SFC concluída. Verifique a saída acima para detalhes." -Type Success
            } else {
                Write-Log "Modo WhatIf: 'sfc /scannow' seria executado para verificar arquivos de sistema." -Type Debug
            }
        } catch {
            Write-Log "ERRO ao executar verificação SFC: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
            Write-Log "Certifique-se de executar o PowerShell como Administrador." -Type Info
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Invoke-DISM-Scan {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Iniciando verificação DISM (Deployment Image Servicing and Management)..." -Type Info
    $activity = "Verificação DISM"

    if ($PSCmdlet.ShouldProcess("verificação DISM", "executar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Iniciando 'DISM /Online /Cleanup-Image /RestoreHealth'. Isso pode levar um tempo..." -PercentComplete 20
            Write-Log "Executando 'DISM /Online /Cleanup-Image /RestoreHealth' para reparar a imagem do Windows." -Type Info
            if (-not (Test-ModoSimulacao)) {
                # DISM requer privilégios de administrador
                $dismResult = DISM /Online /Cleanup-Image /RestoreHealth 2>&1
                $dismResult | Out-Host
                Write-Log "Verificação DISM concluída. Verifique a saída acima para detalhes." -Type Success
            } else {
                Write-Log "Modo WhatIf: 'DISM /Online /Cleanup-Image /RestoreHealth' seria executado." -Type Debug
            }
        } catch {
            Write-Log "ERRO ao executar verificação DISM: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
            Write-Log "Certifique-se de executar o PowerShell como Administrador." -Type Info
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Test-SMART-Drives {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Verificando saúde dos discos (SMART)..." -Type Info
    $activity = "Teste de Saúde SMART dos Discos"

    if ($PSCmdlet.ShouldProcess("saúde dos discos", "verificar (SMART)")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Coletando status SMART dos discos..." -PercentComplete 30
            $drives = Get-WmiObject -Namespace root\wmi -Class MSStorageDriver_FailurePredictStatus -ErrorAction Stop

            if ($null -eq $drives -or $drives.Count -eq 0) {
                Write-Log "Nenhum disco com status SMART encontrado ou WMI inacessível." -Type Warning
                return
            }

            $totalDrives = $drives.Count
            $currentDrive = 0

            foreach ($drive in $drives) {
                $currentDrive++
                $percentComplete = 30 + (($currentDrive / $totalDrives) * 60)
                Grant-WriteProgress -Activity $activity -Status "Analisando disco: $($drive.InstanceName)..." "Disco: $($drive.InstanceName)" -PercentComplete $percentComplete

                if ($drive.PredictFailure) {
                    Write-Log "ALERTA: Disco com PROBLEMAS detectados via SMART: $($drive.InstanceName)" -Type Error
                    if (-not (Test-ModoSimulacao)) { Write-Log "É altamente recomendado fazer backup dos dados deste disco imediatamente." -Type Warning }
                } else {
                    Write-Log "Disco OK (SMART): $($drive.InstanceName)" -Type Success
                }
            }
            Write-Log "Verificação de saúde dos discos (SMART) concluída." -Type Success
        } catch {
            Write-Log "ERRO ao verificar saúde dos discos (SMART): $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Test-Memory {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Iniciando agendamento de teste de memória..." -Type Info
    $activity = "Agendamento de Teste de Memória"

    if ($PSCmdlet.ShouldProcess("teste de memória", "agendar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Iniciando ferramenta de diagnóstico de memória (mdsched.exe)..." -PercentComplete 50
            Write-Log "Abrindo a Ferramenta de Diagnóstico de Memória do Windows. Você precisará selecionar a opção para reiniciar e verificar." -Type Info
            if (-not (Test-ModoSimulacao)) {
                # mdsched.exe abre uma GUI, não é uma operação de console direta.
                # Não haverá uma "saída" que o PowerShell possa capturar diretamente.
                Start-Process -FilePath "mdsched.exe" -Wait -NoNewWindow -ErrorAction Stop
                Write-Log "Ferramenta de Diagnóstico de Memória do Windows iniciada. Siga as instruções na tela." -Type Success
            } else {
                Write-Log "Modo WhatIf: Ferramenta de Diagnóstico de Memória do Windows (mdsched.exe) seria iniciada." -Type Debug
            }
        } catch {
            Write-Log "ERRO ao agendar/iniciar teste de memória: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

#endregion

#region → FUNÇÕES DE TWEAKS DE PRIVACIDADE E REGISTRO (AJUSTADAS)

function Set-SystemTweaks {
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
    param(
        [Parameter(Mandatory=$false)]
        [switch]$ApplyPrivacyTweaks,

        [Parameter(Mandatory=$false)]
        [switch]$ApplyControlPanelTweaks,

        [Parameter(Mandatory=$false)]
        [switch]$ApplyExtraTweaks,

        [Parameter(Mandatory=$false)]
        [switch]$RestoreDefaults
    )

    Write-Log "Iniciando aplicação/restauração de tweaks no sistema..." -Type Info

    if ($ApplyPrivacyTweaks -and $RestoreDefaults) {
        Write-Log "Conflito: Não é possível aplicar tweaks de privacidade e restaurar padrões simultaneamente." -Type Error
        return
    }

    if ($RestoreDefaults) {
        Write-Log "Executando restauração de configurações padrão..." -Type Info
        Restore-ControlPanelTweaks
        return
    }

    $allGrantTweaks = @{}

    # União segura de dicionários de registro: o mesmo caminho pode aparecer em mais de um
    # conjunto (ex.: Explorer, DiagTrack\Settings); "+=" de hashtables lançaria
    # "Item has already been added". Aqui os valores do último conjunto prevalecem.
    function Merge-RegTweaks {
        param([hashtable]$Destino, [hashtable]$Origem)
        foreach ($caminho in @($Origem.Keys)) {
            if (-not $Destino.ContainsKey($caminho)) { $Destino[$caminho] = @{} }
            foreach ($nome in @($Origem[$caminho].Keys)) {
                $Destino[$caminho][$nome] = $Origem[$caminho][$nome]
            }
        }
    }

    if ($ApplyPrivacyTweaks) {
        Write-Log "Preparando para aplicar tweaks de privacidade..." -Type Info
        $privacyChanges = @{
            "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection" = @{AllowTelemetry = 0; CommercialDataOptIn = 0; DoNotShowFeedbackNotifications = 1; MaxTelemetryAllowed = 0; UploadUserActivities = 0};
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" = @{AllowTelemetry = 0; DoNotShowFeedbackNotifications = 1; MaxTelemetryAllowed = 0};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy" = @{TailoredExperiencesWithDiagnosticDataEnabled = 0};
            "HKCU:\SOFTWARE\Microsoft\InputPersonalization" = @{RestrictImplicitTextCollection = 1; RestrictInkingAndTypingPersonalization = 1};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo" = @{Enabled = 0};
            "HKCU:\SOFTWARE\Microsoft\Messaging" = @{IMEPersonalization = 0};
            "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LocationAndSensors" = @{LocationDisabled = 1};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location" = @{Value = "Deny"; LastUsedTimeStop = 0};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Search" = @{CortanaConsent = 0; AllowSearchToUseLocation = 0; BingSearchEnabled = 0; CortanaEnabled = 0; ImmersiveSearch = 0};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\SearchSettings" = @{"Is-CortanaConsent" = 0};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" = @{OemPreInstalledAppsEnabled = 0; PreInstalledAppsEnabled = 0; SilentInstalledAppsEnabled = 0; SoftLandingEnabled = 0; "SubscribedContent-338387Enabled" = 0; "SubscribedContent-338388Enabled" = 0; "SubscribedContent-338389Enabled" = 0; "SubscribedContent-338393Enabled" = 0; "SubscribedContent-353693Enabled" = 0; ContentDeliveryAllowed = 0};
            "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" = @{ContentDeliveryAllowed = 0};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications" = @{GlobalUserBackgroundAccessEnable = 0};
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy" = @{DisableBackgroundAppAccess = 1};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone" = @{Value = "Deny"; LastUsedTimeStop = 0};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam" = @{Value = "Deny"; LastUsedTimeStop = 0};
            "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" = @{SMB1 = 0};
            "HKLM:\SYSTEM\CurrentControlSet\Services\MRxSmb10" = @{Start = 4};
			"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" = @{EnableLUA = 1; ConsentPromptBehaviorAdmin = 5}; # HABILITA UAC (Padrão e Seguro)
            "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack\Settings" = @{AllowDiagnosticDataToFlow = 0};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Workloads\SharedExperience" = @{EnableSharedExperience = 0};
            "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Workloads\SharedExperience" = @{EnableSharedExperience = 0};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Feeds" = @{ShellFeedsTaskbarViewMode = 2};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Store" = @{AutoDownload = 0};
            "HKLM:\SOFTWARE\Policies\Microsoft\OneDrive" = @{DisableFileSyncNGSC = 1; DisablePersonalDrive = 1;};
            "HKCU:\SOFTWARE\Microsoft\OneDrive\Accounts\Business" = @{DisablePersonalDrive = 1};
            "HKCU:\SOFTWARE\Microsoft\GameBar" = @{AllowGameBar = 0; UseNexusForGameBar = 0; ShowStartupPanel = 0};
            "HKLM:\SOFTWARE\Classes\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}" = @{"System.IsPinnedToNameSpaceTree" = 0};
            "HKLM:\SOFTWARE\Classes\Wow6432Node\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}" = @{"System.IsPinnedToNameSpaceTree" = 0};
        }
        Merge-RegTweaks -Destino $allGrantTweaks -Origem $privacyChanges
    }

    if ($ApplyControlPanelTweaks) {
        Write-Log "Preparando para aplicar tweaks do Painel de Controle/Explorer..." -Type Info
        $cpTweaks = @{
            "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" = @{NoControlPanel = 0; NoViewContextMenu = 0; NoDesktop = 0; NoFind = 0};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" = @{Start_JumpListsItems = 0; IconsOnly = 1; ScanNetDrives = 0; HideFileExt = 0; ShowSuperHidden = 1; DisableShake = 1; DontShowNewInstall = 1; LaunchTo = 0; AutoArrange = 0};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" = @{HubMode = 1; ShowRecent = 0; ShowFrequent = 0; Link = 0};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Ribbon" = @{QatExclude = 1};
            "HKCU:\Control Panel\Desktop" = @{WindowArrangementActive = 0; MouseWheelRouting = 0; UserPreferencesMask = [byte[]](0x90,0x12,0x03,0x80,0x10,0x00,0x00,0x00)}; # REG_BINARY (antes era DWORD e corrompia o tipo)
            "HKCU:\Control Panel\Desktop\WindowMetrics" = @{MinAnimate = 0};
        }
        Merge-RegTweaks -Destino $allGrantTweaks -Origem $cpTweaks
    }

    if ($ApplyExtraTweaks) {
        Write-Log "Preparando para aplicar tweaks extras de otimização e segurança..." -Type Info
        # Fora desta lista: WbioSrvc (Windows Hello), NlaSvc (detecção de rede), AeLookupSvc (chave
        # inexistente) e o descritor de segurança (SD) do TaskCache, que era inválido.
        $extraTweaks = @{
            "HKLM:\SOFTWARE\Policies\Microsoft\Edge" = @{TelemetryEnabled = 0};
            "HKCU:\SOFTWARE\Microsoft\Office\Common\ClientTelemetry" = @{EnableTelemetry = 0};
            "HKCU:\SOFTWARE\Microsoft\Office\16.0\Common\ClientTelemetry" = @{EnableTelemetry = 0};
            "HKCU:\SOFTWARE\Microsoft\Office\15.0\Common\ClientTelemetry" = @{EnableTelemetry = 0};
            "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters" = @{EnableSuperfetch = 0; EnablePrefetcher = 0};
            "HKLM:\SYSTEM\CurrentControlSet\Services\SysMain" = @{Start = 4};
            "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" = @{SmartScreenEnabled = "Off"};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" = @{SmartScreenEnabled = "Off"};
            "HKCU:\System\GameConfigStore" = @{GameDVR_Enabled = 0};
            "HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR" = @{AllowGameDVR = 0};
            "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack\Settings" = @{AllowDiagnosticDataToFlow = 0};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy" = @{"01" = 0};
            "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" = @{HiberbootEnabled = 1}; # Inicialização rápida LIGADA em todo o script (decisão do Regnon)
            "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl" = @{AutoReboot = 0};
            "HKLM:\SYSTEM\CurrentControlSet\Services\Fax" = @{Start = 4};
            "HKLM:\SYSTEM\CurrentControlSet\Services\RasAuto" = @{Start = 4};
            "HKLM:\SYSTEM\CurrentControlSet\Services\RemoteAccess" = @{Start = 4};
            "HKLM:\SYSTEM\CurrentControlSet\Services\DPS" = @{Start = 4};
            "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" = @{LocalAccountTokenFilterPolicy = 1};
            "HKLM:\SYSTEM\CurrentControlSet\Services\WSearch" = @{Start = 4};
            "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting" = @{Disabled = 1};
            "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" = @{NtfsDisableLastAccessUpdate = 1};
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" = @{"Start_ShowControlPanel" = 0; "Start_ShowDownloads" = 0};
            "HKLM:\SYSTEM\CurrentControlSet\Services\MapsBroker" = @{Start = 4};
            "HKLM:\SYSTEM\CurrentControlSet\Services\DiagTrack" = @{Start = 4};
            "HKLM:\SYSTEM\CurrentControlSet\Services\dmwappushservice" = @{Start = 4};
        }
        Merge-RegTweaks -Destino $allGrantTweaks -Origem $extraTweaks
    }

    if ($allGrantTweaks.Count -eq 0) {
        Write-Log "Nenhum conjunto de tweaks 'Grant' foi selecionado para aplicação." -Type Info
        return
    }

    $totalChanges = ($allGrantTweaks.Keys | Measure-Object).Count
    $currentChange = 0
    $activity = "Aplicando Tweaks no Registro"

    if ($PSCmdlet.ShouldProcess("tweaks de sistema e registro", "aplicar")) {
        try {
            foreach ($path in $allGrantTweaks.Keys) {
                $currentChange++
                $percentComplete = ($currentChange / $totalChanges) * 100
                Grant-WriteProgress -Activity $activity -Status "Processando caminho: $path" -PercentComplete $percentComplete

                if (-not (Test-Path $path -ErrorAction SilentlyContinue)) {
                    # Nunca cria chave de serviço inexistente (ficaria uma chave fantasma só com Start)
                    if ($path -like "*\CurrentControlSet\Services\*") {
                        Write-Log "Serviço inexistente nesta máquina, ignorado: $path" -Type Debug
                        continue
                    }
                    Write-Log "Verificando/Criando caminho de registro: $path" -Type Debug
                    try {
                        New-Item -Path $path -Force -ErrorAction Stop | Out-Null
                        Write-Log "Caminho de registro criado: $path" -Type Info
                    } catch {
                        Write-Log "ERRO ao criar caminho de registro '$path': $($_.Exception.Message)" -Type Error
                        continue # Pula para o próximo caminho se a criação falhar
                    }
                }

                foreach ($name in $allGrantTweaks.$path.Keys) {
                    $value = $allGrantTweaks.$path.$name
                    Write-Log "Configurando: $path - $name = $(if ($value -is [byte[]]) { ($value | ForEach-Object { $_.ToString('X2') }) -join ' ' } else { $value })" -Type Debug

                    try {
                        # Binário preserva o tipo REG_BINARY (sem -Type viraria DWORD)
                        if ($value -is [byte[]]) {
                            Set-ItemProperty -Path $path -Name $name -Value $value -Type Binary -Force -ErrorAction Stop | Out-Null
                        } else {
                            Set-ItemProperty -Path $path -Name $name -Value $value -Force -ErrorAction Stop | Out-Null
                        }
                    } catch {
                        Write-Log "ERRO ao configurar propriedade '$name' em '$path': $($_.Exception.Message)" -Type Error
                    }
                }
            }
            Write-Log "Tweaks selecionados aplicados com sucesso." -Type Success
        } catch {
            Write-Log "ERRO GERAL ao aplicar tweaks: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

# ---------------------------------------------------------------------------
# Grant-*Tweaks reaproveitam os dicionários de registro de Set-SystemTweaks via
# seus switches -Apply*Tweaks. -Confirm:$false evita travar as rotinas com o
# prompt do ConfirmImpact='High' de Set-SystemTweaks.
# ---------------------------------------------------------------------------
function Set-PrivacyBaseline {
    <#
    .SYNOPSIS
    Linha de base ÚNICA de privacidade (consolida Grant-PrivacyAndBloatwarePrevention, Enable-PrivacyHardening e Grant-PrivacyTweaks).
    .DESCRIPTION
    Aplica a união deduplicada dos ajustes de registro das três funções antigas, em blocos:
    Telemetria, Diagnóstico e feedback, Coleta de entrada, Publicidade e sugestões, Localização,
    Cortana e pesquisa, Apps em segundo plano, Câmera e microfone, Compartilhamento e Wi-Fi Sense,
    SMBv1 e UAC, Prevenção de reinstalação de bloatware, Notícias e interesses, OneDrive e Game Bar.
    Não mexe em SmartScreen, Defender, Windows Update nem serviços de rede.
    IMPORTANTE: chaves HKCU valem SÓ para a conta que está executando o script (não alcançam
    outros perfis nem o perfil padrão de novos usuários). Chaves HKLM valem para a máquina toda.
    Requer administrador para as chaves HKLM; sem isso essas contam como falha.

    DECISÕES SOBRE SOBREPOSIÇÕES E CONFLITOS (mapeamento das três funções):
    - AllowTelemetry=0 (HKLM\...\Policies\DataCollection), AdvertisingInfo\Enabled=0 e
      InputPersonalization\RestrictImplicitTextCollection=1 apareciam em duas funções com o MESMO valor:
      aplicados uma vez só, via reg.exe (como a Enable-PrivacyHardening fazia).
    - ContentDeliveryManager (SubscribedContent-338387/338388) estava na Grant-PrivacyAndBloatwarePrevention
      (condicionada à config) e na Grant-PrivacyTweaks (sem condição), mesmo valor 0: aplicado uma vez.
    - HKCU\...\Store\AutoDownload=0 (Tweaks) e HKLM\...\Policies\WindowsStore\AutoDownload=2 (Prevenção)
      são chaves DIFERENTES, ambas mantidas; a política de HKLM é a que de fato prevalece no Windows.
    - UAC: o conjunto de Tweaks fixava EnableLUA=1 e ConsentPromptBehaviorAdmin=5 (UAC ligado, padrão
      seguro). Mantido assim: esta função nunca reduz o UAC (Disable-UAC é função separada e explícita).
    - Itens que SÓ existiam na Grant-PrivacyAndBloatwarePrevention continuam respeitando os
      interruptores de $ScriptConfig.PrivacyTweaks (DisableWifiSense, DisableCortana,
      DisableFeedbackRequests, DisableAutoUpdatesStoreApps). Os demais eram incondicionais e seguem assim.
    - Em chaves de serviço (CurrentControlSet\Services\*) inexistentes na máquina nada é criado
      (comportamento herdado de Set-SystemTweaks); isso não conta como falha.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param()

    Write-Log "Aplicando a linha de base de privacidade consolidada..." -Type Info
    $activity = "Linha de base de privacidade"

    # Interruptores opcionais da config global (ausente ou falso = item opcional não é aplicado)
    $cfg = $null
    if ($ScriptConfig -and $ScriptConfig.PrivacyTweaks) { $cfg = $ScriptConfig.PrivacyTweaks }

    # Fábrica de itens: P=caminho, N=nome, V=valor, T=tipo, M=método (ps = Set-ItemProperty, reg = reg.exe), F=interruptor da config
    $r = { param($p, $n, $v, $t = 'DWord', $m = 'ps', $f = '') @{ P = $p; N = $n; V = $v; T = $t; M = $m; F = $f } }

    # Caminhos repetidos
    $dcPol  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'
    $dcCv   = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection'
    $inp  = 'HKCU:\SOFTWARE\Microsoft\InputPersonalization'
    $cdmU   = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'
    $srchU  = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Search'
    $capU   = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore'
    $bgU    = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications'
    $shareU = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Workloads\SharedExperience'
    $shareM = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Workloads\SharedExperience'
    $clsid  = '{018D5C66-4533-4307-9B53-224DE2ED1FE6}'

    $blocos = @(
        @{ Nome = 'Telemetria'; Itens = @(
            (& $r $dcPol 'AllowTelemetry' 0 'DWord' 'reg'),
            (& $r $dcPol 'MaxTelemetryAllowed' 0),
            (& $r $dcCv 'AllowTelemetry' 0),
            (& $r $dcCv 'CommercialDataOptIn' 0),
            (& $r $dcCv 'MaxTelemetryAllowed' 0),
            (& $r $dcCv 'UploadUserActivities' 0)
        ) },
        @{ Nome = 'Diagnóstico e feedback'; Itens = @(
            (& $r $dcPol 'DoNotShowFeedbackNotifications' 1),
            (& $r $dcCv 'DoNotShowFeedbackNotifications' 1),
            (& $r 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy' 'TailoredExperiencesWithDiagnosticDataEnabled' 0),
            (& $r 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack\Settings' 'AllowDiagnosticDataToFlow' 0),
            (& $r 'HKCU:\SOFTWARE\Microsoft\Siuf\Rules' 'Period' 0 'DWord' 'ps' 'DisableFeedbackRequests')
        ) },
        @{ Nome = 'Coleta de entrada (digitação, escrita à mão e contatos)'; Itens = @(
            (& $r $inp 'RestrictImplicitTextCollection' 1 'DWord' 'reg'),
            (& $r $inp 'RestrictImplicitInkCollection' 1 'DWord' 'reg'),
            (& $r $inp 'RestrictInkingAndTypingPersonalization' 1),
            (& $r "$inp\TrainedDataStore" 'HarvestContacts' 0 'DWord' 'reg'),
            (& $r 'HKCU:\SOFTWARE\Microsoft\Messaging' 'IMEPersonalization' 0)
        ) },
        @{ Nome = 'Publicidade e sugestões'; Itens = @(
            (& $r 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo' 'Enabled' 0 'DWord' 'reg'),
            (& $r $cdmU 'SubscribedContent-338387Enabled' 0),
            (& $r $cdmU 'SubscribedContent-338388Enabled' 0),
            (& $r $cdmU 'SubscribedContent-338389Enabled' 0),
            (& $r $cdmU 'SubscribedContent-338393Enabled' 0),
            (& $r $cdmU 'SubscribedContent-353693Enabled' 0),
            (& $r $cdmU 'ContentDeliveryAllowed' 0),
            (& $r 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' 'ContentDeliveryAllowed' 0)
        ) },
        @{ Nome = 'Localização'; Itens = @(
            (& $r 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LocationAndSensors' 'LocationDisabled' 1),
            (& $r "$capU\location" 'Value' 'Deny' 'String'),
            (& $r "$capU\location" 'LastUsedTimeStop' 0)
        ) },
        @{ Nome = 'Cortana e pesquisa'; Itens = @(
            (& $r $srchU 'CortanaConsent' 0),
            (& $r $srchU 'AllowSearchToUseLocation' 0),
            (& $r $srchU 'BingSearchEnabled' 0),
            (& $r $srchU 'CortanaEnabled' 0),
            (& $r $srchU 'ImmersiveSearch' 0),
            (& $r 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\SearchSettings' 'Is-CortanaConsent' 0),
            (& $r 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'AllowCortana' 0 'DWord' 'ps' 'DisableCortana')
        ) },
        @{ Nome = 'Apps em segundo plano'; Itens = @(
            (& $r $bgU 'GlobalUserBackgroundAccessEnable' 0),
            (& $r 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' 'DisableBackgroundAppAccess' 1)
        ) },
        @{ Nome = 'Câmera e microfone'; Itens = @(
            (& $r "$capU\microphone" 'Value' 'Deny' 'String'),
            (& $r "$capU\microphone" 'LastUsedTimeStop' 0),
            (& $r "$capU\webcam" 'Value' 'Deny' 'String'),
            (& $r "$capU\webcam" 'LastUsedTimeStop' 0)
        ) },
        @{ Nome = 'Compartilhamento entre dispositivos e Wi-Fi Sense'; Itens = @(
            (& $r $shareU 'EnableSharedExperience' 0),
            (& $r $shareM 'EnableSharedExperience' 0),
            (& $r 'HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\features' 'AutoConnectOpenHotspots' 0 'DWord' 'ps' 'DisableWifiSense'),
            (& $r 'HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\features' 'AutoConnectSuggestedOpenHotspots' 0 'DWord' 'ps' 'DisableWifiSense')
        ) },
        @{ Nome = 'SMBv1 e UAC (UAC permanece ligado)'; Itens = @(
            (& $r 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1' 0),
            (& $r 'HKLM:\SYSTEM\CurrentControlSet\Services\MRxSmb10' 'Start' 4),
            (& $r 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA' 1),
            (& $r 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin' 5)
        ) },
        @{ Nome = 'Prevenção de reinstalação de bloatware (apps patrocinados e Loja)'; Itens = @(
            (& $r $cdmU 'OemPreInstalledAppsEnabled' 0),
            (& $r $cdmU 'PreInstalledAppsEnabled' 0),
            (& $r $cdmU 'SilentInstalledAppsEnabled' 0),
            (& $r $cdmU 'SoftLandingEnabled' 0),
            (& $r 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Store' 'AutoDownload' 0),
            (& $r 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore' 'AutoDownload' 2 'DWord' 'ps' 'DisableAutoUpdatesStoreApps')
        ) },
        @{ Nome = 'Notícias e interesses'; Itens = @(
            (& $r 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Feeds' 'ShellFeedsTaskbarViewMode' 2)
        ) },
        @{ Nome = 'OneDrive'; Itens = @(
            (& $r 'HKLM:\SOFTWARE\Policies\Microsoft\OneDrive' 'DisableFileSyncNGSC' 1),
            (& $r 'HKLM:\SOFTWARE\Policies\Microsoft\OneDrive' 'DisablePersonalDrive' 1),
            (& $r 'HKCU:\SOFTWARE\Microsoft\OneDrive\Accounts\Business' 'DisablePersonalDrive' 1),
            (& $r "HKLM:\SOFTWARE\Classes\CLSID\$clsid" 'System.IsPinnedToNameSpaceTree' 0),
            (& $r "HKLM:\SOFTWARE\Classes\Wow6432Node\CLSID\$clsid" 'System.IsPinnedToNameSpaceTree' 0)
        ) },
        @{ Nome = 'Game Bar'; Itens = @(
            (& $r 'HKCU:\SOFTWARE\Microsoft\GameBar' 'AllowGameBar' 0),
            (& $r 'HKCU:\SOFTWARE\Microsoft\GameBar' 'UseNexusForGameBar' 0),
            (& $r 'HKCU:\SOFTWARE\Microsoft\GameBar' 'ShowStartupPanel' 0)
        ) }
    )

    # Contadores compartilhados com o aplicador
    $estado = @{ Aplicados = 0; Falhas = 0; Ignorados = 0; Simulados = 0 }

    # Aplica UM item; nunca lança exceção (conta a falha e segue para o próximo)
    $aplicar = {
        param($it)
        $rotulo = "$($it.P) : $($it.N) = $($it.V)"
        try {
            if ($it.F -and -not ($cfg -and $cfg.($it.F))) {
                $estado.Ignorados++
                Write-Log "Desligado na configuração ($($it.F)), ignorado: $rotulo" -Type Debug
                return
            }
            if (Test-ModoSimulacao) {
                $estado.Simulados++
                Write-Log "Modo WhatIf: seria aplicado: $rotulo" -Type Debug
                return
            }
            if ($it.M -eq 'reg') {
                # reg.exe usa HKLM\... (sem os dois-pontos) e exige checagem do código de saída
                $chave = $it.P -replace '^(HK[A-Z_]+):\\', '$1\'
                $tipoReg = if ($it.T -eq 'String') { 'REG_SZ' } else { 'REG_DWORD' }
                $saida = & reg.exe add $chave /v $it.N /t $tipoReg /d ([string]$it.V) /f 2>&1
                if ($LASTEXITCODE -ne 0) { throw "reg.exe retornou código $LASTEXITCODE ($saida)" }
            } else {
                if (-not (Test-Path -Path $it.P -ErrorAction SilentlyContinue)) {
                    # Nunca cria chave de serviço inexistente (ficaria uma chave fantasma só com Start)
                    if ($it.P -like '*\CurrentControlSet\Services\*') {
                        $estado.Ignorados++
                        Write-Log "Serviço inexistente nesta máquina, ignorado: $($it.P)" -Type Debug
                        return
                    }
                    New-Item -Path $it.P -Force -ErrorAction Stop | Out-Null
                }
                Set-ItemProperty -Path $it.P -Name $it.N -Value $it.V -Type $it.T -Force -ErrorAction Stop | Out-Null
            }
            $estado.Aplicados++
        } catch {
            $estado.Falhas++
            Write-Log "FALHA ao aplicar '$rotulo': $(Update-SystemErrorMessage $_.Exception.Message)" -Type Warning
        }
    }

    if (-not $PSCmdlet.ShouldProcess("linha de base de privacidade (telemetria, publicidade, localização, Cortana, bloatware)", "aplicar")) { return }

    try {
        $vistos = @{}      # deduplicação: a primeira ocorrência de caminho+nome vence
        $total = $blocos.Count
        $n = 0
        foreach ($bloco in $blocos) {
            $n++
            Grant-WriteProgress -Activity $activity -Status "$($bloco.Nome)..." -PercentComplete (($n / $total) * 100)
            Write-Log "Privacidade: $($bloco.Nome)" -Type Info
            foreach ($item in $bloco.Itens) {
                $id = ("$($item.P)|$($item.N)").ToLowerInvariant()
                if ($vistos.ContainsKey($id)) { Write-Log "Duplicado ignorado: $id" -Type Debug; continue }
                $vistos[$id] = $true
                & $aplicar $item
            }
        }

        if ($estado.Falhas -gt 0) {
            Write-Log "Linha de base de privacidade concluída com $($estado.Falhas) falha(s); aplicados: $($estado.Aplicados), ignorados: $($estado.Ignorados)." -Type Warning
        } elseif (Test-ModoSimulacao) {
            Write-Log "Simulação da linha de base de privacidade concluída: $($estado.Simulados) ajuste(s) seriam aplicados, nada foi alterado." -Type Info
        } else {
            Write-Log "Linha de base de privacidade aplicada com sucesso ($($estado.Aplicados) ajustes, $($estado.Ignorados) ignorados). Chaves HKCU valem só para a conta atual." -Type Success
        }
    } catch {
        Write-Log "ERRO GERAL na linha de base de privacidade: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
    } finally {
        Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
    }
}

# Obsoleta: use Set-PrivacyBaseline. Mantida só por compatibilidade (menus, Invoke-Tweaks, GUI).
function Grant-PrivacyTweaks {
    [CmdletBinding()]
    param()
    # obsoleta: use Set-PrivacyBaseline
    Set-PrivacyBaseline
}

function Grant-ControlPanelTweaks {
    [CmdletBinding()]
    param()
    Write-Log "Aplicando Tweaks de Painel de Controle/Explorer (via Set-SystemTweaks)..." -Type Info
    Set-SystemTweaks -ApplyControlPanelTweaks -Confirm:$false
}

function Grant-ExtraTweaks {
    [CmdletBinding()]
    param()
    Write-Log "Aplicando Tweaks Extras de otimização/segurança (via Set-SystemTweaks)..." -Type Info
    Set-SystemTweaks -ApplyExtraTweaks -Confirm:$false
}

function Enable-PrivacyHardening {
    # obsoleta: use Set-PrivacyBaseline (mantida só por compatibilidade)
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Set-PrivacyBaseline
}

function Disable-Cortana-AndSearch {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Iniciando desativação de Cortana, Windows Search, Telemetria e Relatórios de Erro..." -Type Info
    $activity = "Desativando Cortana e Busca"

    if ($PSCmdlet.ShouldProcess("Cortana e Busca do Windows", "desativar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Desativando Cortana via registro..." -PercentComplete 10
            if (-not (Test-ModoSimulacao)) { reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search" /v AllowCortana /t REG_DWORD /d 0 /f | Out-Null }
            else { Write-Log "Modo WhatIf: Cortana seria desativada via registro." -Type Debug }

            Grant-WriteProgress -Activity $activity -Status "Desativando busca na nuvem via registro..." -PercentComplete 25
            if (-not (Test-ModoSimulacao)) { reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search" /v AllowCloudSearch /t REG_DWORD /d 0 /f | Out-Null }
            else { Write-Log "Modo WhatIf: Busca na nuvem seria desativada." -Type Debug }

            Grant-WriteProgress -Activity $activity -Status "Parando e desabilitando serviço Windows Search (WSearch)..." -PercentComplete 50
            if (-not (Test-ModoSimulacao)) {
                Stop-Service WSearch -Force -ErrorAction SilentlyContinue
                Set-Service WSearch -StartupType Disabled -ErrorAction SilentlyContinue
                Write-Log "Serviço WSearch parado e desabilitado." -Type Debug
            } else { Write-Log "Modo WhatIf: Serviço WSearch seria parado e desabilitado." -Type Debug }

            Grant-WriteProgress -Activity $activity -Status "Desativando telemetria via registro..." -PercentComplete 75
            if (-not (Test-ModoSimulacao)) { reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection" /v AllowTelemetry /t REG_DWORD /d 0 /f | Out-Null }
            else { Write-Log "Modo WhatIf: Telemetria seria desativada." -Type Debug }

            Grant-WriteProgress -Activity $activity -Status "Desativando relatórios de erro via registro..." -PercentComplete 90
            if (-not (Test-ModoSimulacao)) { reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\Windows\ErrorReporting" /v Disabled /t REG_DWORD /d 1 /f | Out-Null }
            else { Write-Log "Modo WhatIf: Relatórios de erro seriam desativados." -Type Debug }

            Write-Log "Cortana, Search, Telemetria e Relatório de Erro desativados com sucesso." -Type Success
        } catch {
            Write-Log "ERRO ao desativar Cortana/Search/Telemetria: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Disable-UAC {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Iniciando desativação do UAC (Controle de Conta de Usuário)..." -Type Warning
    $activity = "Desativação do UAC"
    if ($PSCmdlet.ShouldProcess("UAC", "desativar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Desativando 'EnableLUA' no registro..." -PercentComplete 40
            if (-not (Test-ModoSimulacao)) {
                Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -Value 0 -Force -ErrorAction Stop | Out-Null
            } else {
                Write-Log "Modo WhatIf: 'EnableLUA' seria definido para 0." -Type Debug
            }
            Grant-WriteProgress -Activity $activity -Status "Definindo 'ConsentPromptBehaviorAdmin' para 0..." -PercentComplete 70
            if (-not (Test-ModoSimulacao)) {
                Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "ConsentPromptBehaviorAdmin" -Value 0 -Force -ErrorAction Stop | Out-Null
            } else {
                Write-Log "Modo WhatIf: 'ConsentPromptBehaviorAdmin' seria definido para 0." -Type Debug
            }
            Write-Log "UAC desativado com sucesso. Será necessário reiniciar para que as alterações tenham efeito completo." -Type Success
        } catch {
            Write-Log "ERRO ao desativar o UAC: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
            Write-Log "A desativação do UAC requer privilégios de administrador. Certifique-se de executar o PowerShell como Administrador." -Type Info
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Disable-ActionCenter-Notifications {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Iniciando desabilitação do Action Center e notificações..." -Type Info
    $activity = "Desativando Notificações e Action Center"
    if ($PSCmdlet.ShouldProcess("Action Center e Notificações", "desativar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Desativando Notification Center via registro..." -PercentComplete 30
            if (-not (Test-ModoSimulacao)) {
                reg.exe add "HKCU\SOFTWARE\Policies\Microsoft\Windows\Explorer" /v DisableNotificationCenter /t REG_DWORD /d 1 /f | Out-Null
                reg.exe add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\PushNotifications" /v ToastEnabled /t REG_DWORD /d 0 /f | Out-Null
                reg.exe add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications" /v GlobalUserDisabled /t REG_DWORD /d 1 /f | Out-Null
            } else {
                Write-Log "Modo WhatIf: Notification Center e notificações seriam desativados." -Type Debug
            }
            Write-Log "Action Center e notificações desativados." -Type Success
        } catch {
            Write-Log "Erro ao desativar Action Center: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
        }
    }
}

function Set-VisualPerformance {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param(
        # Caminho opcional de um papel de parede; se omitido, o papel de parede não é alterado.
        [string]$Wallpaper
    )
    Write-Log "Iniciando ajuste visual para melhor performance..." -Type Info
    $activity = "Ajuste de Performance Visual"

    if ($PSCmdlet.ShouldProcess("ajustes visuais para performance", "aplicar")) {
        try {
            Grant-WriteProgress -Activity $activity -Status "Definindo VisualFXSetting para performance..." -PercentComplete 30
            reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" /v VisualFXSetting /t REG_DWORD /d 2 /f | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "reg.exe falhou ao gravar VisualFXSetting (código $LASTEXITCODE)" }

            Grant-WriteProgress -Activity $activity -Status "Ajustando UserPreferencesMask..." -PercentComplete 60
            reg.exe add "HKCU\Control Panel\Desktop" /v UserPreferencesMask /t REG_BINARY /d 9012038010000000 /f | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "reg.exe falhou ao gravar UserPreferencesMask (código $LASTEXITCODE)" }

            # Papel de parede só quando o caminho for informado e existir
            if ($Wallpaper) {
                if (Test-Path -LiteralPath $Wallpaper) {
                    Grant-WriteProgress -Activity $activity -Status "Aplicando papel de parede..." -PercentComplete 85
                    Set-ItemProperty -Path 'HKCU:\Control Panel\Desktop' -Name Wallpaper -Value $Wallpaper -ErrorAction Stop
                    rundll32.exe user32.dll,UpdatePerUserSystemParameters
                } else {
                    Write-Log "Papel de parede não encontrado, mantido o atual: $Wallpaper" -Type Warning
                }
            }

            Write-Log "Visual ajustado para performance com sucesso." -Type Success
            Write-Log "Pode ser necessário reiniciar o Explorer ou o sistema para ver todas as alterações visuais." -Type Info
        } catch {
            Write-Log "ERRO ao ajustar visual para performance: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Grant-SystemOptimizations {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Iniciando rotinas de otimização do sistema..." -Type Info
    $activity = "Otimizações de Sistema"
    $totalSteps = 4 # Ajuste conforme o número de otimizações
    $currentStep = 0

    if ($PSCmdlet.ShouldProcess("otimizações do sistema", "executar")) {
        try {
            $currentStep++
            Grant-WriteProgress -Activity $activity -Status "Otimizando inicialização do sistema..." -PercentComplete (($currentStep / $totalSteps) * 100)
            Write-Log "Verificando otimização de inicialização (Boot Optimization)..." -Type Info
            try {
                $bootKey = "HKLM:\SOFTWARE\Microsoft\Dfrg\BootOptimizeFunction"
                if (Test-Path -LiteralPath $bootKey) {
                    Set-ItemProperty -Path $bootKey -Name "Enable" -Value "Y" -Force -ErrorAction Stop
                    Write-Log "Otimização de inicialização configurada para 'Y'." -Type Success
                } else {
                    Write-Log "Chave BootOptimizeFunction não existe nesta máquina; nada alterado." -Type Warning
                }
            } catch {
                Write-Log "Falha ao otimizar inicialização: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Warning
            }

            # Último acesso e nomes 8.3 (NTFS). Estas chaves são GLOBAIS: valem para todos os volumes,
            # inclusive o do sistema, e são gravadas uma única vez. (Não mexem na Indexação do Windows Search.)
            $currentStep++
            Grant-WriteProgress -Activity $activity -Status "Desativando último acesso e nomes 8.3 (NTFS)..." -PercentComplete (($currentStep / $totalSteps) * 100)
            Write-Log "Desativando atualização de último acesso e nomes 8.3 (valores globais, valem para todos os volumes)..." -Type Info
            try {
                $fsKey = "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem"
                Set-ItemProperty -Path $fsKey -Name "NtfsDisable8dot3NameCreation" -Value 1 -Type DWord -Force -ErrorAction Stop
                Set-ItemProperty -Path $fsKey -Name "NtfsDisableLastAccessUpdate" -Value 1 -Type DWord -Force -ErrorAction Stop
                Write-Log "Último acesso e nomes 8.3 desativados (efeito após reiniciar)." -Type Success
            } catch {
                Write-Log "Falha ao desativar último acesso/8.3: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Warning
            }

            # Desativar despejos de memória para desempenho (não recomendado para diagnóstico)
            $currentStep++
            Grant-WriteProgress -Activity $activity -Status "Desativando despejos de memória (pode impactar diagnósticos)..." -PercentComplete (($currentStep / $totalSteps) * 100)
            Write-Log "Desativando despejos de memória..." -Type Info
            try {
                Write-Log "ATENÇÃO: sem despejo de memória (CrashDump) não haverá dados para diagnosticar travas e telas azuis." -Type Warning
                Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl" -Name "CrashDumpEnabled" -Value 0 -Type DWord -Force -ErrorAction Stop
                Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl" -Name "AutoReboot" -Value 0 -Type DWord -Force -ErrorAction Stop
                Write-Log "Despejos de memória desativados." -Type Success
            } catch {
                Write-Log "Falha ao desativar despejos de memória: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Warning
            }

            Write-Log "Rotinas de otimização do sistema concluídas." -Type Success
        } catch {
            Write-Log "ERRO GERAL durante as rotinas de otimização do sistema: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
            Start-Sleep -Seconds 2
        }
    }
}

function Grant-PrivacyAndBloatwarePrevention {
    # obsoleta: use Set-PrivacyBaseline (mantida só por compatibilidade; lia $ScriptConfig.PrivacyTweaks, hoje tratado dentro de Set-PrivacyBaseline)
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Set-PrivacyBaseline
}

function Grant-GPORegistrySettings {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log -Message "Iniciando aplicação de configurações de GPO via Registro..." -Type Info
    $registrySettings = @(
        @{Path="HKLM:\SOFTWARE\Policies\Microsoft\Windows\DriverSearching"; Key="SearchOrderConfig"; Value=0; Type="DWord"},
        @{Path="HKCU:\SOFTWARE\Policies\Microsoft\Edge"; Key="HideFirstRunExperience"; Value=1; Type="DWord"}
        # ExtensionInstallBlocklist removida de propósito: bloquearia as extensões do colégio.
    )
    foreach ($reg in $registrySettings) {
        if ($PSCmdlet.ShouldProcess($reg.Path, "criar/configurar chave de registro")) {
            try {
                if (-not (Test-Path $reg.Path)) {
                    New-Item -Path $reg.Path -Force -ErrorAction Stop | Out-Null
                    Write-Log -Message "Caminho de registro '$($reg.Path)' criado." -Type Debug
                }
                Set-ItemProperty -Path $reg.Path -Name $reg.Key -Value $reg.Value -Type $reg.Type -ErrorAction Stop
                Write-Log -Message "Configuração '$($reg.Key)' aplicada em '$($reg.Path)'." -Type Success
            } catch {
                Write-Log -Message "Erro ao configurar '$($reg.Key)' em '$($reg.Path)': $($_.Exception.Message)" -Type Warning
            }
        }
    }
    try {
        $feedsPath = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Feeds"
        if ($PSCmdlet.ShouldProcess($feedsPath, "configurar ShellFeedsTaskbarViewMode")) {
            if (-not (Test-Path $feedsPath)) {
                New-Item -Path $feedsPath -Force -ErrorAction Stop | Out-Null
                Write-Log -Message "Caminho '$feedsPath' criado." -Type Debug
            }
            Set-ItemProperty -Path $feedsPath -Name "ShellFeedsTaskbarViewMode" -Value 2 -Type DWord -ErrorAction Stop
            Write-Log -Message "ShellFeedsTaskbarViewMode configurado para 2." -Type Success
        }
    } catch {
        Write-Log -Message "Erro ao configurar ShellFeedsTaskbarViewMode: $($_.Exception.Message). Verifique permissões." -Type Error
    }
}

function Show-PersonalizationMenu {
    <#
    .SYNOPSIS
        Exibe um menu interativo para ajustes de aparência e personalização.
    .DESCRIPTION
        Este menu permite ao usuário escolher e aplicar várias configurações
        visuais do Windows. As ações são executadas por funções auxiliares.
        Esta função foi movida para o escopo global para melhor organização.
    #>
    do {
        Clear-Host
        Write-Host "`n[APARÊNCIA E PERSONALIZAÇÃO]" -ForegroundColor Cyan
        Write-Host " A) Aplicar tema escuro"
        Write-Host " B) Mostrar segundos no relógio da barra de tarefas"
        Write-Host " C) Aplicar visual de performance"
        Write-Host " D) Restaurar menu de contexto clássico (Windows 11)"
        Write-Host " X) Voltar"
        $key = [string]::Concat($Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown").Character).ToUpper()
        switch ($key) {
            'A' { Enable-DarkTheme } # Assumindo que Enable-DarkTheme será uma função separada
            'B' { Enable-TaskbarSeconds } # Assumindo que Enable-TaskbarSeconds será uma função separada
            'C' { Set-PerformanceTheme } # Já corrigida abaixo
            'D' { Enable-ClassicContextMenu } # Assumindo que Enable-ClassicContextMenu será uma função separada
            'X' { return }
            default { Write-Host 'Opção inválida' -ForegroundColor Yellow; Start-Sleep -Seconds 1 }
        }
        Show-SuccessMessage
    } while ($true)
}

function Grant-UITweaks {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()  # usa a config global $ScriptConfig (antes um param [hashtable]$ScriptConfig sombreava o global e zerava a função quando chamada sem argumento)

    Write-Log "Aplicando ajustes na interface do usuário (UI)..." -Type Info
    $activity = "Ajustes de UI"
    $totalSteps = 10 # Ajuste conforme o número de tweaks ativadas
    $currentStep = 0

    if ($PSCmdlet.ShouldProcess("ajustes de UI", "aplicar")) {
        try {
            # Ocultar Botão de Widget da Barra de Tarefas (Windows 11)
            if ($IsWindows11 -and $ScriptConfig.UITweaks.HideWidgetsButton) {
                $currentStep++
                Grant-WriteProgress -Activity $activity -Status "Ocultando botão de Widgets da barra de tarefas..." -PercentComplete (($currentStep / $totalSteps) * 100)
                Write-Log "Ocultando botão de Widgets da barra de tarefas..." -Type Info
                try {
                    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" -Name "TaskbarDa" -Value 0 -Force -ErrorAction Stop
                    Write-Log "Botão de Widgets oculto." -Type Success
                } catch {
                    Write-Log "Falha ao ocultar botão de Widgets: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Warning
                }
            } else {
                Write-Log "Ignorando ocultar botão de Widgets: Não é Windows 11 ou configuração desativada." -Type Info
            }

            # Alinhar Barra de Tarefas ao Centro (Windows 11)
            if ($IsWindows11 -and $ScriptConfig.UITweaks.CenterTaskbar) {
                $currentStep++
                Grant-WriteProgress -Activity $activity -Status "Alinhando barra de tarefas ao centro..." -PercentComplete (($currentStep / $totalSteps) * 100)
                Write-Log "Alinhando barra de tarefas ao centro..." -Type Info
                try {
                    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" -Name "TaskbarAl" -Value 1 -Force -ErrorAction Stop # 0 = Esquerda, 1 = Centro
                    Write-Log "Barra de tarefas alinhada ao centro." -Type Success
                } catch {
                    Write-Log "Falha ao alinhar barra de tarefas: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Warning
                }
            } else {
                Write-Log "Ignorando alinhamento da barra de tarefas: Não é Windows 11." -Type Info
            }

            # Ocultar Caixa de Pesquisa da Barra de Tarefas (Windows 10/11)
            if ($ScriptConfig.UITweaks.HideSearchBox) {
                $currentStep++
                Grant-WriteProgress -Activity $activity -Status "Ocultando caixa de pesquisa da barra de tarefas..." -PercentComplete (($currentStep / $totalSteps) * 100)
                Write-Log "Ocultando caixa de pesquisa da barra de tarefas..." -Type Info
                try {
                    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Search" -Name "SearchboxTaskbarMode" -Value 0 -Force -ErrorAction Stop # 0=Hidden, 1=Icon, 2=Box
                    Write-Log "Caixa de pesquisa oculta." -Type Success
                } catch {
                    Write-Log "Falha ao ocultar caixa de pesquisa: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Warning
                }
            } else {
                $currentStep++
                Grant-WriteProgress -Activity $activity -Status "Exibindo caixa de pesquisa da barra de tarefas (ícone)..." -PercentComplete (($currentStep / $totalSteps) * 100)
                Write-Log "Exibindo caixa de pesquisa da barra de tarefas (ícone)..." -Type Info
                try {
                    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Search" -Name "SearchboxTaskbarMode" -Value 1 -Force -ErrorAction Stop # 0=Hidden, 1=Icon, 2=Box
                    Write-Log "Caixa de pesquisa exibida (apenas ícone)." -Type Success
                } catch {
                    Write-Log "Falha ao exibir caixa de pesquisa: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Warning
                }
            }

            # Exibir Ícones Padrão da Área de Trabalho (Computador, Lixeira, Rede)
            if ($ScriptConfig.UITweaks.ShowDesktopIcons) {
                $currentStep++
                Grant-WriteProgress -Activity $activity -Status "Exibindo ícones padrão da área de trabalho (Computador, Lixeira, Rede)..." -PercentComplete (($currentStep / $totalSteps) * 100)
                Write-Log "Exibindo ícones padrão da área de trabalho (Computador, Lixeira, Rede)..." -Type Info
                try {
                    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel" -Name "{20D04FE0-3AEA-1069-A2D8-08002B30309D}" -Value 0 -Force -ErrorAction Stop # Computador
                    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel" -Name "{645FF040-5081-101B-9F08-00AA002F954E}" -Value 0 -Force -ErrorAction Stop # Lixeira
                    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel" -Name "{F02E4FE1-FEBC-40F0-B804-7C7968309153}" -Value 0 -Force -ErrorAction Stop # Rede
                    Write-Log "Ícones padrão da área de trabalho exibidos." -Type Success
                } catch {
                    Write-Log "Falha ao exibir ícones da área de trabalho: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Warning
                }
            } else {
                $currentStep++
                Grant-WriteProgress -Activity $activity -Status "Ocultando ícones padrão da área de trabalho..." -PercentComplete (($currentStep / $totalSteps) * 100)
                Write-Log "Ocultando ícones padrão da área de trabalho..." -Type Info
                try {
                    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel" -Name "{20D04FE0-3AEA-1069-A2D8-08002B30309D}" -Value 1 -Force -ErrorAction Stop # Computador
                    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel" -Name "{645FF040-5081-101B-9F08-00AA002F954E}" -Value 1 -Force -ErrorAction Stop # Lixeira
                    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel" -Name "{F02E4FE1-FEBC-40F0-B804-7C7968309153}" -Value 1 -Force -ErrorAction Stop # Rede
                    Write-Log "Ícones padrão da área de trabalho ocultos." -Type Success
                } catch {
                    Write-Log "Falha ao ocultar ícones da área de trabalho: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Warning
                }
            }

            Write-Log "Ajustes de UI concluídos." -Type Success
        } catch {
            Write-Log "ERRO GERAL durante a aplicação de ajustes de UI: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

function Set-PerformanceTheme {
    <#
    .SYNOPSIS
        Aplica configurações de desempenho no tema do Windows, desativando efeitos visuais.
    .DESCRIPTION
        Esta função otimiza a experiência visual do Windows para desempenho máximo
        desativando animações, transparências e outros efeitos gráficos que podem
        consumir recursos. O Explorer NÃO é reiniciado por padrão (rotinas desatendidas
        não devem derrubar a área de trabalho): use -ReiniciarExplorer ou saia e entre
        novamente na sessão.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([switch]$ReiniciarExplorer)

    Write-Log "Aplicando configurações de desempenho no tema do Windows..." -Type Info
    if (-not $PSCmdlet.ShouldProcess("tema de desempenho do Windows", "aplicar")) { return }
    try {
        # Define o ajuste de efeitos visuais para 'Ajustar para melhor desempenho'
        Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" -Name "VisualFXSetting" -Value 2 -Type DWord -Force -ErrorAction Stop

        # Controla várias animações e efeitos visuais
        # O valor '9012038010000000' em binário (hex 90 12 03 80 10 00 00 00) desativa a maioria das animações.
        # Equivalente a desmarcar todas as opções em "Ajustar para melhor desempenho" nas Opções de Desempenho.
        Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "UserPreferencesMask" -Value ([byte[]](0x90,0x12,0x03,0x80,0x10,0x00,0x00,0x00)) -Type Binary -Force -ErrorAction Stop

        # Desativa a prevalência de cor na barra de título (DWM - Desktop Window Manager)
        Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\DWM" -Name "ColorPrevalence" -Value 0 -Type DWord -Force -ErrorAction Stop
        # Desativa o Aero Peek
        Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\DWM" -Name "EnableAeroPeek" -Value 0 -Type DWord -Force -ErrorAction Stop
        # Desativa o desfoque atrás das janelas (Blur Behind)
        Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\DWM" -Name "EnableBlurBehind" -Value 0 -Type DWord -Force -ErrorAction Stop
        # Desativa a transparência geral (DWM) - pode ser redundante com a configuração em Grant-UITweaks
        Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\DWM" -Name "EnableTransparency" -Value 0 -Type DWord -Force -ErrorAction Stop

        # Valores REG_SZ do Desktop continuam como texto (sem -Type viravam DWORD)
        # Desativa "Mostrar conteúdo da janela ao arrastar"
        Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "DragFullWindows" -Value "0" -Type String -Force -ErrorAction Stop
        # Reduz o atraso do menu (torna menus mais rápidos)
        Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "MenuShowDelay" -Value "0" -Type String -Force -ErrorAction Stop

        # Configura o suavizamento de fonte (ClearType)
        Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "FontSmoothing" -Value "2" -Type String -Force -ErrorAction Stop
        Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "FontSmoothingType" -Value 1 -Type DWord -Force -ErrorAction Stop
        Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "FontSmoothingGamma" -Value 0 -Type DWord -Force -ErrorAction Stop
        Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "FontSmoothingOrientation" -Value 0 -Type DWord -Force -ErrorAction Stop

        Write-Log "Configurações de desempenho aplicadas ao tema do Windows." -Type Success
    }
    catch {
        Write-Log "Erro ao aplicar tema de desempenho: $($_.Exception.Message)" -Type Error
        return
    }
    # O Explorer só reinicia quando pedido explicitamente (e sob ShouldProcess/-Confirm)
    if ($ReiniciarExplorer) {
        if ($PSCmdlet.ShouldProcess("Explorer", "reiniciar")) { Restart-Explorer }
    } else {
        Write-Log "Para ver todas as mudanças, saia e entre novamente na sessão (ou use -ReiniciarExplorer)." -Type Info
    }
}

#region → FUNÇÕES DE OTIMIZAÇÃO E DESEMPENHO


function Optimize-ExplorerPerformance {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Otimizando Windows Explorer para desempenho..." -Type Info
    if ($PSCmdlet.ShouldProcess("Windows Explorer", "otimizar")) {
        try {
            reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v ListviewAlphaSelect /t REG_DWORD /d 0 /f | Out-Null
            reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v ListviewShadow /t REG_DWORD /d 0 /f | Out-Null
            reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v TaskbarAnimations /t REG_DWORD /d 0 /f | Out-Null
            reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Modules\GlobalSettings\Sizer" /v DetailsContainerSizer /t REG_BINARY /d 00000000000000000000000000000000 /f | Out-Null # Desativar painel de detalhes
            reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Modules\GlobalSettings\PreviewPaneSizer" /v PreviewPaneSizer /t REG_BINARY /d 00000000000000000000000000000000 /f | Out-Null # Desativar painel de visualização
            Write-Log "Windows Explorer otimizado para desempenho." -Type Success
        } catch {
            Write-Log "Erro ao otimizar o Explorer: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
        }
    }
}

function New-SystemRestorePoint {
    Write-Log "Criando ponto de restauração do sistema..." -Type Warning
    try {
        # Garante Proteção do Sistema ligada no drive do sistema e remove o throttle de 24h
        # entre pontos — senão o Checkpoint-Computer falha/ignora silenciosamente e a rede de
        # segurança nunca existe de fato.
        try { Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue } catch {}
        try {
            New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore" `
                -Name "SystemRestorePointCreationFrequency" -Value 0 -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null
        } catch {}
        Checkpoint-Computer -Description "Antes da manutenção Windows" -RestorePointType "MODIFY_SETTINGS"
        Write-Log "Ponto de restauração criado com sucesso." -Type Success
    } catch {
        Write-Log "Erro ao criar ponto de restauração: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
    }
}

function Enable-WindowsHardening {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log -Message "Aplicando hardening de segurança..." -Type Warning
    try {
        if ($PSCmdlet.ShouldProcess("Firewall", "configurar perfil")) {
            # As linhas Set-MpPreference dependem de o Defender estar funcionando.
            # Se der erro 0x800106ba, o serviço WinDefend pode estar parado ou desativado.
            Set-MpPreference -AttackSurfaceReductionRules_Ids "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550" -AttackSurfaceReductionRules_Actions Enabled
            Set-MpPreference -CloudBlockLevel High
            Set-MpPreference -PUAProtection Enabled
            Set-MpPreference -RealtimeProtectionEnabled $true
            Set-MpPreference -ScanAvgCPULoadLimit 50 # Limite de CPU para scans
            Set-MpPreference -DisableIntrusionPreventionSystem $false
            Set-MpPreference -DisableIOAVProtection $false
            Set-MpPreference -DisableScriptScanning $false
            Set-MpPreference -DisableBehaviorMonitoring $false
            Set-MpPreference -DisableBlockAtFirstSight $false
            Set-MpPreference -MAPSReporting Advanced
            Set-MpPreference -SubmitSamplesConsent SendAllData
            Write-Log "Configurações de segurança do Windows Defender aplicadas." -Type Success
        }
    } catch {
        Write-Log "ERRO ao aplicar hardening de segurança: $(Update-SystemErrorMessage $_.Exception.Message)" -Type Error
        Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
    }
}

function Disable-UnnecessaryServices {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param()
    Write-Log "Desativando serviços desnecessários..." -Type Warning
    # Lista sem repetições, em ordem alfabética. Ficam de FORA por risco em máquinas escolares:
    # WbioSrvc (biometria/Windows Hello), SharedAccess (hotspot/ICS), TrkWks (atalhos de rede),
    # lfsvc (localização) e PrintNotify (notificações/extensões de impressora).
    $services = @(
        'diagnosticshub.standardcollector.service', # Diagnostics Hub Standard Collector
        'DiagTrack',            # Telemetria
        'dmwappushservice',     # Telemetria (WAP Push)
        'Fax',                  # Fax
        'MapsBroker',           # Mapas baixados
        'MessagingService',     # Mensagens
        'NetTcpPortSharing',    # Compartilhamento de porta Net.Tcp
        'OneSyncSvc',           # Sincronização
        'PhoneSvc',             # Telefone
        'PimIndexMaintenanceSvc', # Contatos/Calendário
        'RemoteAccess',         # Roteamento e Acesso Remoto
        'RemoteRegistry',       # Registro Remoto
        'RetailDemo',           # Modo Demo
        'SEMgrSvc',             # Pagamentos NFC
        'WalletService',        # Carteira
        'WerSvc',               # Relatório de Erros
        'WMPNetworkSvc',        # Compartilhamento Windows Media Player
        'XblAuthManager',       # Xbox Live Auth
        'XblGameSave',          # Xbox Live Game Save
        'XboxNetApiSvc'         # Xbox Live Networking
    )
    foreach ($svc in $services) {
        $servico = Get-Service -Name $svc -ErrorAction SilentlyContinue
        if (-not $servico) {
            Write-Log "Serviço ${svc} não existe nesta máquina, ignorado." -Type Debug
            continue
        }
        if (-not $PSCmdlet.ShouldProcess($svc, 'desativar serviço')) { continue }
        try {
            Set-Service -Name $svc -StartupType Disabled -ErrorAction Stop
            if ($servico.Status -ne 'Stopped') { Stop-Service -Name $svc -Force -ErrorAction Stop }
            Write-Log "Serviço ${svc} desativado." -Type Success
        }
        catch {
            Write-Log "Falha ao desativar serviço ${svc}: $($_.Exception.Message)" -Type Warning
        }
    }
    Write-Log "Desativação de serviços concluída." -Type Success
}

function Update-WindowsAndDrivers {
    Write-Log "Verificando e instalando atualizações do Windows..." -Type Warning
    try {
        # Só instala o módulo se ausente; falha de módulo/rede é tratada sem derrubar a rotina.
        if (-not (Get-Module -ListAvailable -Name PSWindowsUpdate)) {
            Write-Log "Instalando módulo PSWindowsUpdate..." -Type Info
            Install-Module PSWindowsUpdate -Force -Scope CurrentUser -ErrorAction Stop
        }
        Import-Module PSWindowsUpdate -ErrorAction Stop
        Get-WindowsUpdate -AcceptAll -Install
        Write-Log "Atualizações do Windows concluídas. Se alguma atualização exigir reinício, ele NÃO acontece sozinho -- reinicie manualmente quando for conveniente." -Type Success
    }
    catch {
        Write-Log "Erro ao atualizar o Windows (PSWindowsUpdate indisponível?): $_" -Type Error
    }
    try {
        # Guard de winget — em LTSC/Windows recém-instalado o winget pode não existir.
        if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
            Write-Log "winget não encontrado — pulando atualização de drivers via winget." -Type Warning
        } else {
            Write-Log "Verificando atualizações de drivers via winget..." -Type Warning
            winget upgrade --all --accept-package-agreements --accept-source-agreements
            Write-Log "Atualização de drivers via winget concluída." -Type Success
        }
    }
    catch {
        Write-Log "Erro ao atualizar drivers via winget: $_" -Type Error
    }
}

#endregion

#region → FUNÇÕES TWEAKS

function Enable-DarkTheme {
    Write-Log "Ativando tema escuro..." -Type Warning
    try {
        reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" /v AppsUseLightTheme /t REG_DWORD /d 0 /f | Out-Null
        reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" /v SystemUsesLightTheme /t REG_DWORD /d 0 /f | Out-Null
        Write-Log "Tema escuro ativado." -Type Success
    } 
    catch {
        Write-Log "Erro ao ativar tema escuro: $_" -Type Error
    }
}

function Enable-ClipboardHistory {
    Write-Log "Ativando histórico da área de transferência..." -Type Warning
    try {
        reg.exe add "HKCU\Software\Microsoft\Clipboard" /v EnableClipboardHistory /t REG_DWORD /d 1 /f | Out-Null
        Write-Log "Histórico da área de transferência ativado." -Type Success
    } 
    catch {
        Write-Log "Erro ao ativar histórico da área de transferência: $_" -Type Error
    }
}

function Enable-WindowsUpdateFast {
    Write-Log "Ativando atualizações antecipadas do Windows Update..." -Type Warning
    try {
        reg.exe add "HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings" /v IsContinuousInnovationOptedIn /t REG_DWORD /d 1 /f | Out-Null
        Write-Log "Atualizações antecipadas ativadas." -Type Success
    } 
    catch {
        Write-Log "Erro ao ativar atualizações antecipadas: $_" -Type Error
    }
}

function Enable-RestartAppsAfterReboot {
    Write-Log "Ativando restauração de apps após reinicialização..." -Type Warning
    try {
        # Chave correta (Winlogon do usuário atual), valor RestartApps = 1
        $chaveWl = 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
        if (-not (Test-Path -LiteralPath $chaveWl)) { New-Item -Path $chaveWl -Force | Out-Null }
        Set-ItemProperty -LiteralPath $chaveWl -Name 'RestartApps' -Value 1 -Type DWord -ErrorAction Stop
        Write-Log "Restauração de apps ativada." -Type Success
    } catch {
        Write-Log "Erro ao ativar restauração de apps: $_" -Type Error
    }
}

function Enable-OtherMicrosoftUpdates {
    Write-Log "Ativando updates para outros produtos Microsoft..." -Type Warning
    try {
        reg.exe add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update" /v EnableFeaturedSoftware /t REG_DWORD /d 1 /f | Out-Null
        # Registra o serviço Microsoft Update por COM (flags 7 = registro pendente, fora do WU e online)
        $sm = New-Object -ComObject Microsoft.Update.ServiceManager
        $res = $sm.AddService2('7971f918-a847-4430-9279-4a52d1efe18d', 7, '')
        # ResultCode 2 = Succeeded, 3 = SucceededWithErrors
        if ($res.ResultCode -ne 2 -and $res.ResultCode -ne 3) {
            throw ("AddService2 retornou ResultCode {0}." -f $res.ResultCode)
        }
        Write-Log "Updates para outros produtos Microsoft ativados (serviço Microsoft Update registrado)." -Type Success
    } catch {
        Write-Log "Erro ao ativar updates para outros produtos Microsoft: $_" -Type Error
    }
}

function Enable-Sudo {
    try {
        reg.exe add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Sudo" /v EnableSudo /t REG_DWORD /d 1 /f | Out-Null
Write-Log "✅ Sudo do Windows habilitado! Feche e reabra o terminal para usar." -Type Success
        return $true
    } catch {
Write-Log "❌ Não foi possível habilitar o sudo. $_" -Type Error
        return $false
    }
}

function Enable-TaskbarEndTask {
    $build = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").CurrentBuild
    if ([int]$build -lt 23430) {
        Write-Log "Este recurso exige o Windows 11 build 23430 ou superior." -Type Error
        return
    }

    try {
        reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarDeveloperSettings" /v TaskbarEndTask /t REG_DWORD /d 1 /f | Out-Null
        Write-Log "'Finalizar tarefa' ativado no menu da barra de tarefas." -Type Success
    } catch {
        Write-Log "Erro ao configurar TaskbarEndTask: $_" -Type Error
    }
}

function Enable-TaskbarSeconds {
    Write-Log "Ativando segundos no relógio da barra de tarefas..." -Type Warning
    try {
        reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v ShowSecondsInSystemClock /t REG_DWORD /d 1 /f | Out-Null
        Write-Log "Segundos ativados no relógio da barra de tarefas." -Type Success
    } catch {
        Write-Log "Erro ao ativar segundos no relógio: $_" -Type Error
    }
}

function Rename-Notebook {
    # -NovoNome opcional: com ele, valida e renomeia direto. Sem ele, só pergunta em console real
    # (fora do runspace da GUI e de execução desatendida); fora disso, pula com Warning.
    [CmdletBinding()]
    param([string]$NovoNome)
    if (-not $NovoNome) {
        if (-not (Test-ConsoleInterativoSupremo)) {
            Write-Log "Renomear notebook exige console interativo ou -NovoNome. Nada alterado." -Type Warning
            return
        }
        $NovoNome = Read-Host "Novo nome do notebook (vazio cancela)"
        if ([string]::IsNullOrWhiteSpace($NovoNome)) { Write-Log "Renomeação cancelada." -Type Warning; return }
    }
    $NovoNome = $NovoNome.Trim()
    # 1 a 15 caracteres; letras, números, hífen e sublinhado (ex.: Jhully_Lenovo); sem ser só números
    if ($NovoNome -notmatch '^[A-Za-z0-9_-]{1,15}$' -or $NovoNome -match '^\d+$') {
        Write-Log "Nome inválido ('$NovoNome'): use de 1 a 15 letras, números, hífen ou sublinhado, sem acentos e sem ser só números." -Type Error
        return
    }
    try {
        Rename-Computer -NewName $NovoNome -Force -ErrorAction Stop
        Write-Log "Nome do notebook alterado para: $NovoNome. Reinicie para aplicar." -Type Success
    } catch {
        Write-Log "Erro ao renomear o notebook: $($_.Exception.Message)" -Type Error
    }
    Start-Sleep -Seconds 2
}

function Grant-HardenOfficeMacros {
    Write-Log "Desabilitando macros perigosos do Office..." -Type Warning
    try {
        $officePaths = @(
        "HKCU\Software\Microsoft\Office\16.0\Word\Security",
        "HKCU\Software\Microsoft\Office\16.0\Excel\Security",
        "HKCU\Software\Microsoft\Office\16.0\PowerPoint\Security"
    )

    foreach ($path in $officePaths) {
        try {
            New-Item -Path $path -Force | Out-Null
            Set-ItemProperty -Path $path -Name "VBAWarnings" -Value 4
            Set-ItemProperty -Path $path -Name "AccessVBOM" -Value 0
            Write-Log "Macros desativadas em: $path" -Type Success
        } 
        catch {
            Write-Log "Erro ao ajustar segurança em ${path}: $_" -Type Warning
        }
    }
    }
    catch {
        Write-Log "Erro ao desabilitar macros perigosos do Office: $_" -Type Error
    }
}

function Set-OptimizedPowerPlan {
    [CmdletBinding(SupportsShouldProcess = $true)]
    # Plano Alto desempenho (o mesmo das auditorias de rede). Telas não são alteradas.
    param()
    $altoDesempenho = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
    if ($PSCmdlet.ShouldProcess("Plano de energia", "Alto desempenho")) {
        try {
            powercfg /setactive $altoDesempenho 2>$null | Out-Null
            if ($LASTEXITCODE -ne 0) {
                # Plano oculto/ausente nesta máquina (comum em notebooks de fabricante): cria uma cópia a
                # partir do GUID embutido do Windows e ativa a cópia.
                Write-Log "Plano Alto desempenho indisponível; criando a partir do GUID embutido (duplicatescheme)..." -Type Info
                $saida = powercfg /duplicatescheme $altoDesempenho 2>&1 | Out-String
                $codigoDup = $LASTEXITCODE
                $achado = [regex]::Match($saida, '[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}')
                if ($codigoDup -ne 0 -or -not $achado.Success) { throw "não foi possível criar o plano Alto desempenho (powercfg código $codigoDup)" }
                powercfg /setactive $achado.Value | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "powercfg /setactive código $LASTEXITCODE" }
            }
            # Inicialização rápida LIGADA (decisão do Regnon; vale também em Set-SystemTweaks)
            Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" -Name HiberbootEnabled -Value 1 -Type DWord -ErrorAction Stop
            Write-Log -Message "Plano Alto desempenho ativado." -Type Success
        } catch { Write-Log -Message "Erro ao configurar plano de energia: $($_.Exception.Message)" -Type Error }
    }
}

#endregion

function Remove-OneDrive-AndRestoreFolders {
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
    param()
    Write-Log "Removendo OneDrive e restaurando pastas padrão..." -Type Warning
    if (-not $PSCmdlet.ShouldProcess("OneDrive (todos os perfis)", "remover")) { return }
    # Segurança: se Desktop, Documentos ou Imagens apontam para o OneDrive, abortar
    # (remover o OneDrive deixaria o usuário sem acesso às pastas redirecionadas).
    try {
        $usf = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" -ErrorAction Stop
        $redirecionadas = @()
        foreach ($nome in @('Desktop','Personal','My Pictures')) {
            $v = $usf.$nome
            if ($v -and ([Environment]::ExpandEnvironmentVariables([string]$v) -match 'OneDrive')) { $redirecionadas += "$nome=$v" }
        }
        if ($redirecionadas.Count -gt 0) {
            Write-Log "Remoção do OneDrive ABORTADA: pastas do usuário apontam para o OneDrive ($($redirecionadas -join '; ')). Mova-as de volta antes." -Type Error
            return
        }
    } catch {
        Write-Log "Não foi possível verificar as pastas redirecionadas ao OneDrive ($($_.Exception.Message)). Remoção abortada por segurança." -Type Error
        return
    }
    try {
        taskkill.exe /F /IM "OneDrive.exe"
    } 
    catch {
        Write-Log "Erro ao remover OneDrive: $_" -Type Error
    }
Write-Output "Remove OneDrive"
if (Test-Path "$env:systemroot\System32\OneDriveSetup.exe") {
    & "$env:systemroot\System32\OneDriveSetup.exe" /uninstall
}
if (Test-Path "$env:systemroot\SysWOW64\OneDriveSetup.exe") {
    & "$env:systemroot\SysWOW64\OneDriveSetup.exe" /uninstall
}

Write-Output "Removing OneDrive leftovers"
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:localappdata\Microsoft\OneDrive"
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:programdata\Microsoft OneDrive"
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:systemdrive\OneDriveTemp"
If ((Test-Path "$env:userprofile\OneDrive") -and ((Get-ChildItem "$env:userprofile\OneDrive" -Recurse -Force -ErrorAction SilentlyContinue | Measure-Object).Count -eq 0)) {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:userprofile\OneDrive"
}

# A pasta "OneDrive" de cada perfil só é apagada se estiver VAZIA (evita destruir
# arquivos ainda sincronizados); o cache em AppData\Local\Microsoft\OneDrive é seguro de remover.
Write-Output "Removendo sobras do OneDrive de todos os perfis de usuario (seguro, so pasta vazia)"
Get-ChildItem -Path "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    $profileOneDrive = Join-Path $_.FullName "OneDrive"
    $profileAppData  = Join-Path $_.FullName "AppData\Local\Microsoft\OneDrive"
    try {
        if ((Test-Path $profileOneDrive) -and ((Get-ChildItem $profileOneDrive -Recurse -Force -ErrorAction SilentlyContinue | Measure-Object).Count -eq 0)) {
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $profileOneDrive
            Write-Log "OneDrive (vazio) removido do perfil $($_.BaseName)" -Type Success
        }
        if (Test-Path $profileAppData) {
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $profileAppData
        }
    } catch {
        Write-Log "AVISO ao limpar OneDrive do perfil $($_.BaseName): $($_.Exception.Message)" -Type Warning
    }
}

Write-Output "Disable OneDrive via Group Policies"
New-FolderForced -Path "HKLM:\SOFTWARE\Wow6432Node\Policies\Microsoft\Windows\OneDrive"
Set-ItemProperty -Path "HKLM:\SOFTWARE\Wow6432Node\Policies\Microsoft\Windows\OneDrive" "DisableFileSyncNGSC" 1

Write-Output "Remove Onedrive from explorer sidebar"
New-PSDrive -PSProvider "Registry" -Root "HKEY_CLASSES_ROOT" -Name "HKCR"
mkdir -Force "HKLM:\SOFTWARE\Classes\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}"
Set-ItemProperty -Path "HKLM:\SOFTWARE\Classes\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}" "System.IsPinnedToNameSpaceTree" 0
mkdir -Force "HKLM:\SOFTWARE\Classes\Wow6432Node\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}"
Set-ItemProperty -Path "HKLM:\SOFTWARE\Classes\Wow6432Node\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}" "System.IsPinnedToNameSpaceTree" 0
Remove-PSDrive "HKCR"

# Thank you Matthew Israelsson
Write-Output "Removing run hook for new users"
reg load "hku\Default" "C:\Users\Default\NTUSER.DAT"
reg delete "HKEY_USERS\Default\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v "OneDriveSetup" /f
reg unload "hku\Default"

Write-Output "Removing startmenu entry"
Remove-Item -Force -ErrorAction SilentlyContinue "$env:userprofile\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\OneDrive.lnk"

Write-Output "Removing scheduled task"
Get-ScheduledTask -TaskPath '\' -TaskName 'OneDrive*' -ea SilentlyContinue | Unregister-ScheduledTask -Confirm:$false

Write-Output "Waiting for explorer to complete loading"
Start-Sleep 10
}

function Backup-Registry {
    Write-Log "Fazendo backup do registro (SOFTWARE, SYSTEM, HKCU)..." -Type Warning
    try {
        $bkpPath = "$env:USERPROFILE\Documents\reg_backup_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
        New-Item -Path $bkpPath -ItemType Directory | Out-Null
        reg.exe save HKLM\SOFTWARE "$bkpPath\HKLM_SOFTWARE.reg" /y | Out-Null
        reg.exe save HKLM\SYSTEM "$bkpPath\HKLM_SYSTEM.reg" /y | Out-Null
        reg.exe save HKCU "$bkpPath\HKCU.reg" /y | Out-Null
        Write-Log "Backup do registro salvo em: $bkpPath" -Type Success
    } catch { Write-Log "Erro ao fazer backup do registro: $_" -Type Error }
}

function Restore-Registry {
    # $BkpPath opcional: sem ele, mantém o Read-Host interativo (menu de texto). Com ele,
    # não há prompt (necessário para rodar a partir da GUI, sem console).
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
    param([string]$BkpPath)
    if (-not $BkpPath) {
Write-Log "Digite o caminho da pasta onde está o backup do registro:" -Type Info
        $BkpPath = Read-Host "Exemplo: C:\Users\SeuUsuario\Desktop\reg_backup_20250704_140000"
    }
    if ([string]::IsNullOrWhiteSpace($BkpPath) -or -not (Test-Path -LiteralPath $BkpPath -PathType Container)) {
        Write-Log "Pasta de backup não encontrada: '$BkpPath'. Nada foi restaurado." -Type Error
        return
    }
    $itens = @(
        @{ Chave = 'HKLM\SOFTWARE'; Arq = 'HKLM_SOFTWARE.reg' },
        @{ Chave = 'HKLM\SYSTEM';   Arq = 'HKLM_SYSTEM.reg' },
        @{ Chave = 'HKCU';          Arq = 'HKCU.reg' }
    )
    # Valida todos os arquivos antes de restaurar qualquer chave
    foreach ($i in $itens) {
        if (-not (Test-Path -LiteralPath (Join-Path $BkpPath $i.Arq) -PathType Leaf)) {
            Write-Log "Arquivo de backup ausente: $(Join-Path $BkpPath $i.Arq). Nada foi restaurado." -Type Error
            return
        }
    }
    if (-not $PSCmdlet.ShouldProcess("Registro ($BkpPath)", "restaurar HKLM\SOFTWARE, HKLM\SYSTEM e HKCU")) { return }
    $falhas = 0
    foreach ($i in $itens) {
        $arq = Join-Path $BkpPath $i.Arq
        try {
            & reg.exe restore $i.Chave $arq 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) {
                $falhas++
                Write-Log "Falha ao restaurar $($i.Chave) (código $LASTEXITCODE)." -Type Error
            } else {
                Write-Log "$($i.Chave) restaurado." -Type Success
            }
        } catch {
            $falhas++
            Write-Log "Erro ao restaurar $($i.Chave): $_" -Type Error
        }
    }
    if ($falhas -eq 0) { Write-Log "Registro restaurado a partir de $BkpPath." -Type Success }
    else { Write-Log "Restauração concluída com $falhas falha(s). Verifique o log." -Type Error }
}

function Invoke-WindowsActivator {
    Clear-Host
Write-Log "==== ATIVAÇÃO DO WINDOWS ====" -Type Info
Write-Log "Executando script de ativação oficial (get.activated.win)..." -Type Warning
    try {
        irm https://get.activated.win | iex
        Write-Log "Script de ativação executado com sucesso." -Type Success
    } catch {
        Write-Log "Erro ao executar o script de ativação: $_" -Type Error
    }
    
}

function Invoke-ChrisTitusToolbox {
    Clear-Host
Write-Log "==== CHRIS TITUS TOOLBOX ====" -Type Info
Write-Log "Executando toolbox oficial do site christitus.com..." -Type Warning
    try {
        irm christitus.com/win | iex
        Write-Log "Chris Titus Toolbox executado com sucesso." -Type Success
    } catch {
        Write-Log "Erro ao executar o script do Chris Titus: $_" -Type Error
    }
}

function Update-ScriptFromCloud {
    Clear-Host
Write-Log "=======================" -Type Info
Write-Log "ATUALIZANDO SCRIPT..." -Type Info
Write-Log "=======================" -Type Info

    $hostNuvem = 'script.colegiomundodosaber.com.br'
    $urlNuvem  = "https://$hostNuvem"
    try {
        # Teste TCP 443 (ICMP costuma ser bloqueado e não prova que o HTTPS responde)
        Write-Log "Verificando conexão com servidor (TCP 443)..." -Type Warning
        $tcp = New-Object System.Net.Sockets.TcpClient
        try {
            $iar = $tcp.BeginConnect($hostNuvem, 443, $null, $null)
            $ok = $iar.AsyncWaitHandle.WaitOne(5000, $false) -and $tcp.Connected
        } finally { $tcp.Close() }
        if (-not $ok) {
            Write-Log "Sem conexão com $hostNuvem na porta 443. Atualização abortada." -Type Error
            return
        }

        # TLS 1.2 explícito (necessário no Windows PowerShell 5.1)
        try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

        Write-Log "Baixando script atualizado do Colégio Mundo do Saber..." -Type Warning
        $conteudo = Invoke-RestMethod -Uri $urlNuvem -UseBasicParsing -ErrorAction Stop
        $conteudo = [string]$conteudo

        # Validação: conteúdo não vazio e sintaxe PowerShell válida antes de executar
        if ([string]::IsNullOrWhiteSpace($conteudo)) { throw "Download vazio." }
        $erros = $null; $tokens = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($conteudo, [ref]$tokens, [ref]$erros)
        if ($erros -and $erros.Count -gt 0) { throw "O script baixado não passou na validação de sintaxe ($($erros.Count) erro(s))." }

        Invoke-Expression $conteudo
        Write-Log "Script atualizado com sucesso!" -Type Success
    } catch {
        # Sem mensagem de sucesso em caso de falha
        Write-Log "Falha ao atualizar script: $($_.Exception.Message)" -Type Error
    }
}

#endregion

#region → FUNÇÕES DE RESTAURAÇÃO E UNDO

function Restore-DefaultUAC {
    Write-Log "Tentando restaurar as configurações padrão do UAC..." -Type Warning

    try {
        Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -Value 1 -Force -ErrorAction Stop | Out-Null
        Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "ConsentPromptBehaviorAdmin" -Value 5 -Force -ErrorAction Stop | Out-Null

        Write-Log "UAC restaurado para as configurações padrão com sucesso. Será necessário reiniciar para que as alterações tenham efeito completo." -Type Success
Write-Log "UAC restaurado. Reinicie o computador para aplicar as alterações." -Type Success
    } catch {
        Write-Log "Erro ao restaurar o UAC: $_" -Type Error
Write-Log "Erro ao restaurar o UAC. Verifique o log." -Type Error
    }
}

function Restore-DefaultIPv6 {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param()
    Write-Log "Reabilitando IPv6..." -Type Warning
    if (-not $PSCmdlet.ShouldProcess("IPv6", "restaurar DisabledComponents anterior")) { return }
    try {
        $chave = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters"
        $bkp = Get-SupremoBackupIPv6
        $anterior = $null
        if (Test-Path -LiteralPath $bkp) {
            $anterior = (Get-Content -LiteralPath $bkp -ErrorAction Stop | Select-Object -First 1)
        }
        if ($anterior -and $anterior -ne 'AUSENTE') {
            # Restaura exatamente o valor que existia antes do Disable-IPv6
            New-ItemProperty -Path $chave -Name "DisabledComponents" -PropertyType DWord -Value ([int]$anterior) -Force -ErrorAction Stop | Out-Null
            Write-Log "IPv6: DisabledComponents restaurado para o valor anterior ($anterior)." -Type Success
        } else {
            # Sem backup ou valor antes ausente: remove a chave (padrão do Windows)
            if (Get-ItemProperty -Path $chave -Name "DisabledComponents" -ErrorAction SilentlyContinue) {
                Remove-ItemProperty -Path $chave -Name "DisabledComponents" -ErrorAction Stop
            }
            Write-Log "IPv6: DisabledComponents removido (padrão do Windows)." -Type Success
        }
        Write-Log "IPv6 reabilitado. Reinicie o computador para aplicar." -Type Success
    } catch { Write-Log "Erro ao reabilitar IPv6: $_" -Type Error }
}

function Restore-Registry-FromBackup {
    # Mantido por compatibilidade (Invoke-Undo/menu): delega para Restore-Registry.
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
    param([string]$BkpPath)
    if ($BkpPath) { Restore-Registry -BkpPath $BkpPath -WhatIf:$WhatIfPreference }
    else { Restore-Registry -WhatIf:$WhatIfPreference }
}

function Undo-PrivacyHardening {
    Write-Log "Desfazendo ajustes de privacidade agressivos..." -Type Warning
    try {
        reg.exe delete "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo" /v Enabled /f | Out-Null
        reg.exe delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection" /v AllowTelemetry /f | Out-Null
        reg.exe delete "HKCU\SOFTWARE\Microsoft\InputPersonalization" /v RestrictImplicitTextCollection /f | Out-Null
        reg.exe delete "HKCU\SOFTWARE\Microsoft\InputPersonalization" /v RestrictImplicitInkCollection /f | Out-Null
        reg.exe delete "HKCU\SOFTWARE\Microsoft\InputPersonalization\TrainedDataStore" /v HarvestContacts /f | Out-Null
        Write-Log "Ajustes de privacidade revertidos." -Type Success
    } catch { Write-Log "Erro ao desfazer privacidade: $_" -Type Error }
}

function Restore-VisualPerformanceDefault {
    Write-Log "Restaurando configurações visuais para o padrão..." -Type Warning
    try {
        reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" /v VisualFXSetting /t REG_DWORD /d 0 /f | Out-Null
        Write-Log "Configurações visuais restauradas." -Type Success
    } catch { Write-Log "Erro ao restaurar visual: $_" -Type Error }
}

function Grant-ActionCenter-Notifications {
    Write-Log "Reabilitando Action Center e notificações..." -Type Warning
    try {
        reg.exe delete "HKCU\SOFTWARE\Policies\Microsoft\Windows\Explorer" /v DisableNotificationCenter /f | Out-Null
        reg.exe add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\PushNotifications" /v ToastEnabled /t REG_DWORD /d 1 /f | Out-Null
        reg.exe add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications" /v GlobalUserDisabled /t REG_DWORD /d 0 /f | Out-Null
        Write-Log "Action Center e notificações reabilitados." -Type Success
    } catch { Write-Log "Erro ao reabilitar Action Center: $_" -Type Error }
}

function Enable-SMBv1 {
    # Habilita o SMBv1 DE FATO (antes, sem o switch, a função desativava). Alto risco: só para redes antigas.
    # O switch -EnableSMBv1 continua aceito por compatibilidade e é redundante.
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([switch]$EnableSMBv1)
    Write-Log -Message "Habilitando protocolo SMBv1..." -Type Info
    Write-Log -Message "ATENÇÃO: Ativar SMBv1 expõe vulnerabilidades conhecidas (ex.: WannaCry). Use apenas se necessário." -Type Warning
    if ($PSCmdlet.ShouldProcess("SMBv1", "ativar protocolo")) {
        try {
            # Checagem independente de idioma (o dism em pt-BR devolve "Estado : Desabilitado")
            $feature = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop
            if ($feature.State -ne 'Enabled') {
                Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction Stop | Out-Null
                Write-Log -Message "Recurso SMB1Protocol habilitado." -Type Success
            } else {
                Write-Log -Message "Recurso SMB1Protocol já estava habilitado." -Type Info
            }
            if (Get-Command Set-SmbServerConfiguration -ErrorAction SilentlyContinue) {
                Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force -Confirm:$false -ErrorAction Stop
            }
            Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "SMB1" -Value 1 -Type DWord -ErrorAction Stop
            Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\MRxSmb10" -Name "Start" -Value 3 -Type DWord -ErrorAction Stop # Driver cliente em demanda (padrão)
            Write-Log -Message "SMBv1 habilitado. Reinicie o computador para concluir." -Type Success
        } catch {
            Write-Log -Message "Erro ao habilitar SMBv1: $(Update-SystemErrorMessage $_.Exception.Message). Considere SMBv2/3." -Type Error
        }
    }
}

function Disable-SMBv1 {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    Write-Log "Desativando o SMBv1..." -Type Warning
    if (-not $PSCmdlet.ShouldProcess("SMBv1", "desativar protocolo")) { return }
    try {
        # Recurso opcional: checagem por Get-WindowsOptionalFeature (independente de idioma)
        $feature = Get-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -ErrorAction SilentlyContinue
        if ($feature -and $feature.State -ne 'Disabled') {
            Write-Log "Desabilitando o recurso SMB1Protocol..." -Type Info
            Disable-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -NoRestart -ErrorAction Stop | Out-Null
        } else {
            Write-Log "Recurso SMB1Protocol não encontrado ou já desabilitado." -Type Info
        }

        # Servidor SMB: desliga só o protocolo SMB1 (o serviço LanmanServer e o compartilhamento seguem de pé)
        if (Get-Command Set-SmbServerConfiguration -ErrorAction SilentlyContinue) {
            Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false -ErrorAction Stop
        }
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "SMB1" -Value 0 -Type DWord -Force -ErrorAction Stop

        # Driver cliente SMBv1: desativado na inicialização (driver de kernel, vale após reiniciar)
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\MRxSmb10" -Name "Start" -Value 4 -Type DWord -Force -ErrorAction Stop

        Write-Log "SMBv1 desativado. Reinicialização recomendada; o compartilhamento de arquivos e impressoras não foi interrompido." -Type Success
    } catch {
        Write-Log "Erro ao desativar o SMBv1: $($_.Exception.Message)" -Type Error
    }
}

function Restore-OfficeMacros {
    Write-Log "Restaurando comportamento padrão de macros do Office..." -Type Warning
    try {
        reg.exe delete "HKCU\Software\Microsoft\Office\16.0\Word\Security" /v VBAWarnings /f | Out-Null
        reg.exe delete "HKCU\Software\Microsoft\Office\16.0\Excel\Security" /v VBAWarnings /f | Out-Null
        Write-Log "Macros do Office retornaram ao padrão." -Type Success
    } catch { Write-Log "Erro ao restaurar macros: $_" -Type Error }
}

function Restore-OneDrive {
    $onedriveSetup = "$env:SystemRoot\SysWOW64\OneDriveSetup.exe"
    if (Test-Path $onedriveSetup) {
        Start-Process $onedriveSetup
        Write-Log "OneDrive reinstalado." -Type Success
    } else {
        Write-Log "OneDriveSetup.exe não encontrado!" -Type Error
    }
}

function Restore-BloatwareSafe {
    Write-Log "Reinstalando aplicativos essenciais..." -Type Warning
    $apps = @(
        "Microsoft.WindowsCalculator",
        "Microsoft.WindowsNotepad",
        "Microsoft.ScreenSketch",           # Ferramenta de Captura
        "Microsoft.WindowsSoundRecorder",   # Gravador de Voz
        "Microsoft.WindowsCamera",
        "Microsoft.Linkedin"
    )

    foreach ($app in $apps) {
        try {
            $pkgs = @(Get-AppxPackage -AllUsers -Name $app -ErrorAction SilentlyContinue)
            if ($pkgs.Count -gt 0) {
                # Pode haver mais de um pacote (várias contas/versões): trata cada um.
                foreach ($pkg in $pkgs) {
                    $manifest = Join-Path $pkg.InstallLocation "AppxManifest.xml"
                    if (Test-Path -LiteralPath $manifest) {
                        Add-AppxPackage -DisableDevelopmentMode -Register $manifest -ErrorAction Stop
                        Write-Log "${app} reinstalado com sucesso." -Type Success
                    } else {
                        Write-Log "AppxManifest não encontrado para ${app}." -Type Error
                    }
                }
            } else {
                Write-Log "$app não está instalado. Pulando." -Type Warning
            }
        } catch {
            Write-Log "Erro ao reinstalar ${app}: $($_.Exception.Message)" -Type Error
        }
    }

    Show-SuccessMessage
}

# Restauração focada apenas nas chaves de Painel de Controle/Explorer, com os mesmos
# valores-padrão da seção "Explorer e Visual FX" de Restore-SystemDefaults.
function Restore-ControlPanelTweaks {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    Write-Log "Restaurando configurações de Painel de Controle/Explorer para o padrão..." -Type Warning
    $cpDefaults = @{
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" = @{NoControlPanel = 0; NoViewContextMenu = 0; NoDesktop = 0; NoFind = 0};
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" = @{Start_JumpListsItems = 10; IconsOnly = 0; ScanNetDrives = 1; HideFileExt = 1; ShowSuperHidden = 0; DisableShake = 0; DontShowNewInstall = 0; LaunchTo = $null; AutoArrange = 1}; # LaunchTo = $null: remove o valor (volta ao padrão do Windows)
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" = @{HubMode = 0; ShowRecent = 1; ShowFrequent = 1; Link = 1};
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Ribbon" = @{QatExclude = 0};
        "HKCU:\Control Panel\Desktop" = @{WindowArrangementActive = 1; MouseWheelRouting = 1; UserPreferencesMask = [byte[]](0x9E,0x1E,0x07,0x80,0x12,0x00,0x00,0x00)}; # REG_BINARY padrão do Windows
        "HKCU:\Control Panel\Desktop\WindowMetrics" = @{MinAnimate = 1};
    }
    if ($PSCmdlet.ShouldProcess("Painel de Controle/Explorer", "restaurar para o padrão")) {
        foreach ($p in $cpDefaults.Keys) {
            if (-not (Test-Path $p)) {
                try { New-Item -Path $p -Force -ErrorAction Stop | Out-Null }
                catch { Write-Log "ERRO ao criar caminho '$p': $($_.Exception.Message)" -Type Error; continue }
            }
            foreach ($n in $cpDefaults.$p.Keys) {
                $v = $cpDefaults.$p.$n
                try {
                    if ($null -eq $v) { Remove-ItemProperty -Path $p -Name $n -ErrorAction SilentlyContinue }   # valor padrão = ausente
                    elseif ($v -is [byte[]]) { Set-ItemProperty -Path $p -Name $n -Value $v -Type Binary -Force -ErrorAction Stop }
                    else { Set-ItemProperty -Path $p -Name $n -Value $v -Force -ErrorAction Stop }
                }
                catch { Write-Log "ERRO ao restaurar '$n' em '$p': $($_.Exception.Message)" -Type Error }
            }
        }
        Write-Log "Configurações de Painel de Controle/Explorer restauradas para o padrão." -Type Success
    }
}

function Restore-SystemDefaults {
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
    param()

    Write-Log "Iniciando restauração das configurações do sistema para o padrão (revertendo tweaks aplicados)..." -Type Warning

    # Dicionário de alterações de registro para restaurar padrões
    # ATENÇÃO: Os valores aqui devem ser os valores PADRÃO do Windows ou os valores que reabilitam funcionalidades.
    $restoreDefaults = @{
        # --- Configurações de Explorer e Visual FX (origem: Grant-ControlPanelTweaks e parte de Restore-ControlPanelTweaks) ---
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" = @{NoControlPanel = 0; NoViewContextMenu = 0; NoDesktop = 0; NoFind = 0};
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" = @{
            Start_JumpListsItems = 10; # Padrão é 10 atalhos recentes
            IconsOnly = 0; # Mostrar miniaturas
            ScanNetDrives = 1; # Verificar programas ao iniciar
            HideFileExt = 1; # Ocultar extensões de arquivos (padrão)
            ShowSuperHidden = 0; # Ocultar arquivos de sistema (padrão)
            DisableShake = 0; # Habilitar 'shake to minimize'
            DontShowNewInstall = 0; # Habilitar notificações de novos programas instalados
            LaunchTo = $null; # $null remove o valor (padrão do Windows)
            AutoArrange = 1; # Ativar o auto-organizar ícones
            Hidden = 0; # Ocultar arquivos e pastas ocultos (valor padrão 0 ou 1 dependendo da versão/config) - Cuidado: 1 aqui mostra ocultos! Mantenho 1 para visibilidade se o "Grant" desabilitou
            
        };
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" = @{HubMode = 0; ShowRecent = 1; ShowFrequent = 1; Link = 1}; # HubMode = 0 é o padrão. Link = 1 para mostrar "Atalho para"
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Ribbon" = @{QatExclude = 0}; # Habilita Quick Access no ribbon
        "HKCU:\Control Panel\Desktop" = @{
            WindowArrangementActive = 1; # Habilitar o snap para janelas
            MouseWheelRouting = 1; # Habilitar a rolagem de janelas inativas
            UserPreferencesMask = [byte[]](0x9E,0x1E,0x07,0x80,0x12,0x00,0x00,0x00); # REG_BINARY padrão (reverte FadeEffect)
            DragFullWindows = "0"; # Padrão do Windows (contorno ao arrastar) - CUIDADO: Seu Restore original tinha "2" (conteúdo), o padrão é "0" ou "1". Ajustei para "0" (contorno).
            FontSmoothing = "2"; # ClearType
        };
        "HKCU:\Control Panel\Desktop\WindowMetrics" = @{MinAnimate = 1}; # Habilita animação de minimizar/maximizar

        # --- Configurações de Privacidade e Telemetria (origem: Grant-PrivacyTweaks) ---
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection" = @{AllowTelemetry = 1; CommercialDataOptIn = 1; DoNotShowFeedbackNotifications = 0; MaxTelemetryAllowed = 3; UploadUserActivities = 1};
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" = @{AllowTelemetry = 1; DoNotShowFeedbackNotifications = 0; MaxTelemetryAllowed = 3};
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy" = @{TailoredExperiencesWithDiagnosticDataEnabled = 1};
        "HKCU:\SOFTWARE\Microsoft\InputPersonalization" = @{RestrictImplicitTextCollection = 0; RestrictInkingAndTypingPersonalization = 0};
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo" = @{Enabled = 1};
        "HKCU:\SOFTWARE\Microsoft\Messaging" = @{IMEPersonalization = 1};
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LocationAndSensors" = @{LocationDisabled = 0};
        # Para Location e Câmera/Microfone, o valor padrão pode ser 'Allow' ou 'Prompt'. 'Value' = 'Allow' e LastUsedTimeStop = 0
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location" = @{Value = "Allow"; LastUsedTimeStop = 0};
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone" = @{Value = "Allow"; LastUsedTimeStop = 0};
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam" = @{Value = "Allow"; LastUsedTimeStop = 0};

        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Search" = @{CortanaConsent = 1; AllowSearchToUseLocation = 1; BingSearchEnabled = 1; CortanaEnabled = 1; ImmersiveSearch = 1};
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\SearchSettings" = @{"Is-CortanaConsent" = 1};

        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" = @{OemPreInstalledAppsEnabled = 1; PreInstalledAppsEnabled = 1; SilentInstalledAppsEnabled = 1; SoftLandingEnabled = 1; "SubscribedContent-338387Enabled" = 1; "SubscribedContent-338388Enabled" = 1; "SubscribedContent-338389Enabled" = 1; "SubscribedContent-338393Enabled" = 1; "SubscribedContent-353693Enabled" = 1; ContentDeliveryAllowed = 1};
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" = @{ContentDeliveryAllowed = 1};

        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications" = @{GlobalUserBackgroundAccessEnable = 1}; # Habilita globalmente
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy" = @{DisableBackgroundAppAccess = 0}; # Política para todos os apps

        # SMBv1 NÃO é reativado aqui (política do script; o padrão atual do Windows também é desativado). Use Enable-SMBv1 se realmente precisar.

        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" = @{EnableLUA = 1; ConsentPromptBehaviorAdmin = 5}; # Habilita UAC (Padrão 5)
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Notifications\Settings" = @{NOC_Global_Enabled = 1}; # Habilita Notificações
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack\Settings" = @{AllowDiagnosticDataToFlow = 1}; # Habilita Compartilhamento de Diagnósticos
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Workloads\SharedExperience" = @{EnableSharedExperience = 1}; # Habilita Experiências Compartilhadas
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Workloads\SharedExperience" = @{EnableSharedExperience = 1}; # Habilita Experiências Compartilhadas
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Feeds" = @{ShellFeedsTaskbarViewMode = 0}; # Habilita sugestões na Timeline
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Store" = @{AutoDownload = 1}; # Habilita Download de Conteúdo Automático (MS Store)

        "HKLM:\SOFTWARE\Policies\Microsoft\OneDrive" = @{DisableFileSyncNGSC = 0; DisablePersonalDrive = 0}; # Reabilita OneDrive
        "HKCU:\SOFTWARE\Microsoft\OneDrive\Accounts\Business" = @{DisablePersonalDrive = 0}; # Reabilita OneDrive

        "HKCU:\SOFTWARE\Microsoft\GameBar" = @{AllowGameBar = 1; UseNexusForGameBar = 1; ShowStartupPanel = 1}; # Reabilita Game Bar

        "HKLM:\SOFTWARE\Classes\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}" = @{"System.IsPinnedToNameSpaceTree" = 1}; # Reabilita OneDrive na barra lateral
        "HKLM:\SOFTWARE\Classes\Wow6432Node\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}" = @{"System.IsPinnedToNameSpaceTree" = 1};

        # --- Tweaks Extras (origem: Grant-ExtraTweaks) ---
        "HKLM:\SOFTWARE\Policies\Microsoft\Edge" = @{TelemetryEnabled = 1}; # Habilita Telemetria para Microsoft Edge
        "HKCU:\SOFTWARE\Microsoft\Office\Common\ClientTelemetry" = @{EnableTelemetry = 1}; # Habilita telemetria do Office
        "HKCU:\SOFTWARE\Microsoft\Office\16.0\Common\ClientTelemetry" = @{EnableTelemetry = 1};
        "HKCU:\SOFTWARE\Microsoft\Office\15.0\Common\ClientTelemetry" = @{EnableTelemetry = 1};

        "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters" = @{EnableSuperfetch = 3; EnablePrefetcher = 3}; # Padrão é 3 (boot, apps, DLLs)
        "HKLM:\SYSTEM\CurrentControlSet\Services\SysMain" = @{Start = 2}; # Habilita o serviço (Automático)

        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" = @{SmartScreenEnabled = "On"}; # Habilita SmartScreen

        "HKCU:\System\GameConfigStore" = @{GameDVR_Enabled = 1}; # Habilita Game DVR
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR" = @{AllowGameDVR = 1}; # Habilita Game DVR

        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy" = @{"01" = 1}; # Habilita Limpeza Automática do Disco (Storage Sense)

        "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" = @{HiberbootEnabled = 1}; # Habilita Fast Startup
        "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl" = @{AutoReboot = 1}; # Habilita reinicialização automática em caso de BSOD

        "HKLM:\SYSTEM\CurrentControlSet\Services\Fax" = @{Start = 3}; # Habilita Serviço de Fax (Manual ou Automatico)
        "HKLM:\SYSTEM\CurrentControlSet\Services\RasAuto" = @{Start = 3}; # Habilita Serviço de Acesso Remoto (Manual ou Automatico)
        "HKLM:\SYSTEM\CurrentControlSet\Services\RemoteAccess" = @{Start = 3}; # Habilita Serviço de Acesso Remoto (Manual ou Automatico)
        "HKLM:\SYSTEM\CurrentControlSet\Services\DPS" = @{Start = 2}; # Habilita Serviço de Política de Diagnóstico (Automático)

        "HKLM:\SYSTEM\CurrentControlSet\Services\WSearch" = @{Start = 2}; # Habilita Serviço de Windows Search (Automático)
        "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting" = @{Disabled = 0}; # Habilita Relatório de Erros do Windows

        "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" = @{NtfsDisableLastAccessUpdate = 0}; # Desabilita (padrão) Last Access Time

        "HKLM:\SYSTEM\CurrentControlSet\Services\WbioSrvc" = @{Start = 3}; # Habilita serviço Biometric (Manual ou Automatico)

        # TaskCache (UpdateOrchestrator/Maintenance): o script não grava mais o descritor de segurança (SD)
        # dessas tarefas e este restore NÃO mexe em permissões do TaskCache (chaves protegidas).

        "HKLM:\SYSTEM\CurrentControlSet\Services\NlaSvc" = @{Start = 2}; # Habilita Conectividade de Rede (Automático)
        "HKLM:\SYSTEM\CurrentControlSet\Services\MapsBroker" = @{Start = 3}; # Habilita Download de Mapas (Manual)
        "HKLM:\SYSTEM\CurrentControlSet\Services\DiagTrack" = @{Start = 2}; # Habilita Serviços de Usuário Conectado e Telemetria (Automático)
        "HKLM:\SYSTEM\CurrentControlSet\Services\dmwappushservice" = @{Start = 2}; # Habilita Serviço de Coleta de Telemetria de Compatibilidade (Automático)
    }

    $totalChanges = ($restoreDefaults.Keys | Measure-Object).Count
    $currentChange = 0
    $activity = "Restaurando Padrões do Sistema no Registro"

    if ($PSCmdlet.ShouldProcess("configurações de sistema para o padrão", "restaurar")) {
        try {
            foreach ($path in $restoreDefaults.Keys) {
                $currentChange++
                $percentComplete = ($currentChange / $totalChanges) * 100
                Grant-WriteProgress -Activity $activity -Status "Processando caminho: $path" -PercentComplete $percentComplete

                # Não precisamos criar a chave aqui, pois estamos restaurando valores em chaves que deveriam existir.
                # Se uma chave foi DELETADA por um tweak, o restore não a recriaria automaticamente,
                # a menos que você especificamente a recrie aqui com New-Item.
                # No seu caso, os tweaks estão definindo valores, não deletando chaves pai.

                foreach ($name in $restoreDefaults.$path.Keys) {
                    $value = $restoreDefaults.$path.$name
                    Write-Log "Restaurando: $path - $name = $value" -Type Debug

                    try {
                        if (-not (Test-ModoSimulacao)) {
                            if ($null -eq $value) {
                                # $null = valor padrão é ausente: remove (ex.: LaunchTo)
                                Remove-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue
                            } elseif ($value -is [byte[]]) {
                                Set-ItemProperty -Path $path -Name $name -Value $value -Type Binary -Force -ErrorAction Stop | Out-Null
                            } else {
                                Set-ItemProperty -Path $path -Name $name -Value $value -Force -ErrorAction Stop | Out-Null
                            }
                        } else {
                            Write-Log "Modo WhatIf: Propriedade '$name' seria restaurada para '$value' em '$path'." -Type Debug
                        }
                    } catch {
                        Write-Log "ERRO ao restaurar propriedade '$name' em '$path': $($_.Exception.Message)" -Type Error
                    }
                }
            }
            Write-Log "Configurações do sistema restauradas para o padrão com sucesso." -Type Success
        } catch {
            Write-Log "ERRO GERAL ao restaurar configurações do sistema: $($_.Exception.Message)" -Type Error
            Write-Log "Detalhes do Erro: $($_.Exception.ToString())" -Type Error
        } finally {
            Grant-WriteProgress -Activity $activity -Status "Concluído" -PercentComplete 100
        }
    }
}

#endregion

#region → EXECUÇÃO PRINCIPAL
try {
    if ($WhatIf) {
        Write-Log -Message "=== MODO SIMULAÇÃO (WhatIf) ATIVADO ===" -Type Warning
    }

    # 2) Criar ponto de restauração (se solicitado)
    if ($CreateRestorePoint) {
        Write-Log -Message "Iniciando criação do Restore Point..." -Type Info

        $cpParams = @{
            Description      = "Antes do Script Supremo" 
            RestorePointType = "MODIFY_SETTINGS" 
        }
        if ($WhatIf) { $cpParams['WhatIf'] = $true } 

        Checkpoint-Computer @cpParams 

        Write-Log -Message "Ponto de restauração solicitado." -Type Success
    }

    # 3) Rodar remoção de bloatware
    if ($RunBloatwareRemoval -or $RunAllCleanup) {
        Write-Log -Message "Iniciando remoção de bloatware..." -Type Info 
        # Invoke-Bloatware não aceita -WhatIf: em simulação a etapa não é executada
        $p = @{}
        if ($WhatIf) { Write-Log -Message "Simulação: Invoke-Bloatware não suporta -WhatIf, etapa não executada." -Type Warning } else { Invoke-Bloatware @p }
    }

    # 4) Rodar ajustes de privacidade
    if ($RunPrivacyTweaks -or $RunAllCleanup) {
        Write-Log -Message "Aplicando tweaks de privacidade..." -Type Info 
        # Grant-PrivacyTweaks não aceita -WhatIf: em simulação a etapa não é executada
        $p = @{}
        if ($WhatIf) { Write-Log -Message "Simulação: Grant-PrivacyTweaks não suporta -WhatIf, etapa não executada." -Type Warning } else { Grant-PrivacyTweaks @p }
    }

    # 5) Rodar otimização de rede
    if ($RunNetworkOptimization -or $RunAllCleanup) {
        Write-Log -Message "Aplicando otimizações de rede..." -Type Info
        $p = @{}; if ($WhatIf) { $p.WhatIf = $true }
        Optimize-NetworkPerformance @p
    }

    # 6) Instalar aplicativos (se solicitado) - Assumindo que Install-Applications existe em outro trecho
    # if ($RunAppInstallation) {
    #     Write-Log -Message "Iniciando instalação de aplicativos..." -Type Info
    #     Install-Applications @($(if ($WhatIf) { @{WhatIf=$true} } else { @{} }))
    # }

    # 7) Rodar diagnósticos (se solicitado)
    if ($RunDiagnostics) {
        Write-Log -Message "Executando diagnósticos do sistema..." -Type Info
        $p = @{}; if ($WhatIf) { $p.WhatIf = $true }
        Invoke-All-DiagnosticsAdvanced @p
    }

    # 8) Remover Copilot (se solicitado)
    if ($RemoveCopilot) {
        Write-Log -Message "Removendo Windows Copilot..." -Type Info
        # Assume que a função Remove-SystemBloatwareexiste e será chamada aqui
        # Remove-SystemBloatware@($(if ($WhatIf) { @{WhatIf=$true} } else { @{} }))
    }

    # 9) Desativar Recall (se solicitado)
    if ($DisableRecall) {
        Write-Log -Message "Desativando Windows Recall..." -Type Info
        $p = @{}; if ($WhatIf) { $p.WhatIf = $true }
        Disable-WindowsRecall @p
    }

    # 10) Executar Windows Update (se solicitado)
    if ($RunWindowsUpdate) {
        Write-Log -Message "Iniciando gerenciamento de atualizações do Windows..." -Type Info
        # Assinatura nova: [-Modo Todas|Criticas|Listar] [-AutoReboot]; aqui só as críticas, sem reinício automático
        $p = @{ Modo = 'Criticas' }; if ($WhatIf) { $p.WhatIf = $true }
        Grant-WindowsUpdates @p
    }

    # 11) Aplicar plano de energia otimizado (se solicitado)
    if ($ApplyOptimizedPowerPlan) {
        Write-Log -Message "Aplicando plano de energia otimizado..." -Type Info
        $p = @{}; if ($WhatIf) { $p.WhatIf = $true }
        Set-OptimizedPowerPlan @p
    }

    Write-Log -Message "Script concluído com sucesso." -Type Success
}
catch {
    $msg = $_.Exception.Message
    Write-Host "[ERROR] Erro crítico: $msg" -ForegroundColor Red
    exit 1
}
#endregion

# Funções de Controle do Menu (Podem ser simples chamadas de cmdlet)
function Restart-ComputerConfirmation {
    Write-Log "Reiniciando o computador em 5 segundos..." -Type Info
    Start-Sleep -Seconds 5
    Restart-Computer -Force -Confirm:$false
}

function Stop-ComputerConfirmation {
    Write-Log "Desligando o computador em 5 segundos..." -Type Info
    Start-Sleep -Seconds 5
    Stop-Computer -Force -Confirm:$false
}

#region → MENUS

function Show-FullMaintenance {
    Clear-Host
Write-Log "=============================================" -Type Info
Write-Log "        INICIANDO MANUTENÇÃO COMPLETA        " -Type Info
Write-Log "=============================================" -Type Info
    Write-Log "Iniciando Manutenção Completa..." Yellow

    # Sequência lógica de chamadas aos novos menus e funções
    # A maioria dos menus já tem sua própria opção de "Executar Todos" (Opção 1)
    # Então, vamos simular a seleção da Opção 1 dentro de cada submenu
    # Nota: Show-MainMenu não tem "Executar Todos", suas opções são os submenus em si.

Write-Log "Executando: Menu de Instalação de Programas (Opção 1 - Todas as Ferramentas)..." -Type Success
    # Chamando a função Install-Applications que está dentro de Show-InstallationMenu opção 1
    Install-Applications
    Install-PortableApps
    # Se Show-InstallationMenu tivesse outras funções que não estivessem em Install-Applications,
    # ou uma opção de "Executar Todas" mais abrangente, chamaria essa opção aqui.
    Start-Sleep 2

Write-Log "Executando: Menu de Rede e Impressoras (Opção 1 - Todas as Configurações de Rede)..." -Type Success
    # Chamando as funções que estão dentro de Show-NetworkMenu opção 1
    Install-NetworkPrinters
    Invoke-ContasEscola
    Optimize-NetworkPerformance
    Start-Sleep 2

Write-Log "Executando: Menu de Configurações Avançadas (Opção 1 - Todas as Configurações)..." -Type Success
    # Chamando as funções que estão dentro de Show-AdvancedSettingsMenu opção 1
    Disable-SMBv1
    Grant-HardenOfficeMacros
    Start-Sleep 2

Write-Log "Executando: Menu de Utilitários do Sistema (Opção 1 - Todas as Tarefas de Otimização)..." -Type Success
    # Chamando as funções que estão dentro de Show-UtilitiesMenu opção 1
    Invoke-BloatwareReview

    Remove-OneDrive-AndRestoreFolders
    Invoke-Cleanup
    
    Grant-PrivacyTweaks
    Grant-ControlPanelTweaks
    Grant-ExtraTweaks
    Disable-Cortana-AndSearch
    Start-Sleep 2

Write-Log "Executando: Menu de Diagnóstico e Informações (Opção 1 - Todas as Verificações)..." -Type Success
    # Chamando as funções que estão dentro de Show-DiagnosticsMenu opção 1
    sfc /scannow
    Dism /Online /Cleanup-Image /RestoreHealth
    # Chkdsk é omitido aqui por requerer reboot
    Start-Sleep 2

Write-Log "=============================================" -Type Info
Write-Log "        MANUTENÇÃO COMPLETA CONCLUÍDA!       " -Type Info
Write-Log "=============================================" -Type Info
    Write-Log "Manutenção Completa Concluída." Green
    Show-SuccessMessage
    [Console]::ReadKey($true) | Out-Null
}

function Show-PersonalizationTweaksMenu {
    do {
        Clear-Host
Write-Log "=============================================" -Type Info
Write-Log "   MENU DE PERSONALIZAÇÃO E NOVOS RECURSOS   " -Type Info
Write-Log "=============================================" -Type Info
        Write-Log "Exibindo menu de Personalização e Novos Recursos..." Blue

Write-Log " A. Ativar atualizações antecipadas do Windows Update"
Write-Log " B. Ativar 'Finalizar tarefa' na barra de tarefas"
Write-Log " C. Ativar histórico da área de transferência"
Write-Log " D. Ativar modo escuro"
Write-Log " E. Habilitar sudo embutido (Windows 11 24H2+)"
Write-Log " F. Mostrar segundos no relógio"
Write-Log " G. Restauração de apps após reinício"
Write-Log " H. Updates para outros produtos Microsoft"
Write-Log " Z. Executar Todos os Ajustes de Personalização (Sequência)" -Type Success
Write-Log "`n X. Voltar ao Menu Anterior"
Write-Log "=============================================" -Type Info

        $key = Read-MenuKey
        Write-Log "Opção escolhida no menu de Personalização: $key" Blue

        switch ($key) {
            'A' { Enable-WindowsUpdateFast; Show-SuccessMessage }
            'B' { Enable-TaskbarEndTask; Show-SuccessMessage }
            'C' { Enable-ClipboardHistory; Show-SuccessMessage }
            'D' { Enable-DarkTheme; Show-SuccessMessage }
            'E' { Enable-Sudo; Show-SuccessMessage }
            'F' { Enable-TaskbarSeconds; Show-SuccessMessage }
            'G' { Enable-RestartAppsAfterReboot; Show-SuccessMessage }
            'H' { Enable-OtherMicrosoftUpdates; Show-SuccessMessage }
            'Z' {
Write-Log "Executando: Todos os Ajustes de Personalização..." -Type Warning
                Enable-TaskbarEndTask
                Enable-WindowsUpdateFast
                Enable-DarkTheme
                Enable-ClipboardHistory
                Enable-RestartAppsAfterReboot
                Enable-TaskbarSeconds
                Enable-OtherMicrosoftUpdates
                Enable-Sudo
Write-Log "Todos os Ajustes de Personalização Concluídos!" -Type Success
                [Console]::ReadKey($true) | Out-Null
            }
            'x' { return }
            'X' { return }
            default {
Write-Log "`nOpção inválida! Pressione qualquer tecla para continuar." -Type Error
                [Console]::ReadKey($true) | Out-Null
            }
        }
    } while ($true)
}

function Show-AdvancedSettingsMenu {
    Show-MenuSupremo -Titulo 'MENU: CONFIGURAÇÕES AVANÇADAS' -Itens @(
        @{ Tecla = 'A'; Rotulo = 'Ajustar Tema para Desempenho'; Acao = { Set-PerformanceTheme } }
        @{ Tecla = 'B'; Rotulo = 'Aplicar Configurações de GPO e Registro'; Acao = { Grant-GPORegistrySettings } }
        @{ Tecla = 'C'; Rotulo = 'Desativar UAC'; Acao = { Disable-UAC } }
        @{ Tecla = 'D'; Rotulo = 'Habilitar Fim de Tarefa na Barra de Tarefas'; Acao = { Enable-TaskbarEndTask } }
        @{ Tecla = 'E'; Rotulo = 'Habilitar Histórico da Área de Transferência'; Acao = { Enable-ClipboardHistory } }
        @{ Tecla = 'F'; Rotulo = 'Habilitar Menu de Contexto Clássico'; Acao = { Enable-ClassicContextMenu } }
        @{ Tecla = 'G'; Rotulo = 'Aplicar Plano de Energia Alto Desempenho'; Acao = { Set-OptimizedPowerPlan } }
        @{ Tecla = 'H'; Rotulo = 'Habilitar Reforço de Segurança do Windows'; Acao = { Enable-WindowsHardening } }
        @{ Tecla = 'I'; Rotulo = 'Habilitar Segundos na Barra de Tarefas'; Acao = { Enable-TaskbarSeconds } }
        @{ Tecla = 'J'; Rotulo = 'Habilitar SMBv1 (se necessário para redes antigas)'; Acao = { Enable-SMBv1 } }
        @{ Tecla = 'K'; Rotulo = 'Habilitar Sudo (se disponível e desejado)'; Acao = { Enable-Sudo } }
        @{ Tecla = 'M'; Rotulo = 'Otimizações Gerais de Sistema'; Acao = { Grant-SystemOptimizations } }
        @{ Tecla = 'N'; Rotulo = 'Otimizar Desempenho do Explorer'; Acao = { Optimize-ExplorerPerformance } }
        @{ Tecla = 'O'; Rotulo = 'Otimizar Volumes (Desfragmentar/ReTrim)'; Acao = { Optimize-Volumes } }
        @{ Tecla = 'P'; Rotulo = 'Personalização e Novos Recursos (submenu)'; Acao = { Show-PersonalizationTweaksMenu }; Sucesso = $false }
        @{ Tecla = 'Q'; Rotulo = 'Renomear Notebook'; Acao = { Rename-Notebook } }
        @{ Tecla = 'Z'; Rotulo = 'Rotina Completa (Executa todas as opções acima)'; Cor = 'Green'; Acao = { Invoke-Tweaks } }
        @{ Tecla = 'X'; Rotulo = 'Voltar ao menu anterior'; Cor = 'Red' }
    )
}

function Show-AppsMenu {
    Show-MenuSupremo -Titulo 'MENU: INSTALAÇÃO E FERRAMENTAS' -Itens @(
        @{ Tecla = 'A'; Rotulo = 'Atualizar Windows e Drivers (PSWindowsUpdate + winget)'; Acao = { Update-WindowsAndDrivers } }
        @{ Tecla = 'B'; Rotulo = 'Desinstalar Aplicativos UWP (Microsoft Store)'; Acao = { Start-Process "ms-settings:appsfeatures" } }
        @{ Tecla = 'C'; Rotulo = 'Gerenciar Programas e Recursos (Abrir)'; Acao = { Start-Process "appwiz.cpl" } }
        @{ Tecla = 'D'; Rotulo = 'Instalar Aplicativos (escolher da lista)'; Sucesso = $false; Acao = {
                # Seletor com checkbox: deixa escolher quais apps instalar antes de rodar.
                $appsEscolhidos = Show-AppInstallPicker
                if ($null -eq $appsEscolhidos -or $appsEscolhidos.Count -eq 0) {
                    Write-Host 'Nenhum aplicativo selecionado. Instalação cancelada.' -ForegroundColor Yellow
                    Start-Sleep -Seconds 1
                } else {
                    Install-Applications -Apps $appsEscolhidos
                    Show-SuccessMessage
                }
            } }
        @{ Tecla = 'E'; Rotulo = 'Instalar/Atualizar PowerShell'; Acao = { Update-PowerShell } }
        @{ Tecla = 'F'; Rotulo = 'Reparar Print/Ferramenta de Captura + Instalar Lightshot'; Acao = { Invoke-ScreenshotToolFix } }
        @{ Tecla = 'Z'; Rotulo = 'Rotina Completa (Executa todas as opções relacionadas)'; Cor = 'Green'; Acao = { Invoke-AppsAndTools } }
        @{ Tecla = 'X'; Rotulo = 'Voltar ao menu anterior'; Cor = 'Red' }
    )
}

function Show-DiagnosticsMenu {
    Show-MenuSupremo -Titulo 'MENU: DIAGNÓSTICOS' -Itens @(
        @{ Tecla = 'A'; Rotulo = 'Executar Todos os Diagnósticos Avançados'; Acao = { Invoke-All-DiagnosticsAdvanced } }
        @{ Tecla = 'B'; Rotulo = 'Mostrar Informações do Sistema'; Acao = { Show-SystemInfo } }
        @{ Tecla = 'C'; Rotulo = 'Mostrar Uso de Disco'; Acao = { Show-DiskUsage } }
        @{ Tecla = 'D'; Rotulo = 'Testar Memória'; Acao = { Test-Memory } }
        @{ Tecla = 'Z'; Rotulo = 'Rotina Completa (Executa todas as opções relacionadas)'; Cor = 'Green'; Acao = { Invoke-Diagnose } }
        @{ Tecla = 'X'; Rotulo = 'Voltar ao menu anterior'; Cor = 'Red' }
    )
}

function Initialize-AcessoRemoto {
    <#
    .SYNOPSIS
        Prepara este notebook para acesso remoto (equivalente ao PWS.cmd da pasta Tecnologia) e,
        opcionalmente, inclui máquinas/faixas no TrustedHosts.
    .DESCRIPTION
        Em ordem: (1) política de execução do usuário = RemoteSigned (nunca Unrestricted);
        (2) redes conectadas como Privadas (em rede Pública o WinRM recusa conexões);
        (3) liga o WinRM e abre o firewall (Enable-PSRemoting, também no Windows PowerShell 5.1);
        (4) PowerShell 7 (Update-PowerShell, idempotente); (5) TrustedHosts, só se pedido.
        NÃO cria conta nem senha de administrador (isso fica no "Remoto 1" da pasta Tecnologia).
        Repositório público: nenhuma faixa de IP é embutida; informe em -TrustedHosts ou use
        -FaixaLocal, ou digite quando o console perguntar.
    .PARAMETER TrustedHosts
        Hosts, IPs ou faixas separados por vírgula (ex.: 'NOTE-01,192.168.1.*'). Vazio = não mexe,
        a menos que -FaixaLocal seja usado ou o console interativo pergunte. '*' sozinho é recusado.
    .PARAMETER FaixaLocal
        Inclui a faixa /24 da rede atual deste notebook (calculada pelo IP do adaptador com gateway).
    .PARAMETER SemPowerShell7
        Pula a instalação/atualização do PowerShell 7.
    #>
    [CmdletBinding(SupportsShouldProcess=$true)]
    param(
        [string]$TrustedHosts = '',
        [switch]$FaixaLocal,
        [switch]$SemPowerShell7
    )

    if (-not (Test-IsAdmin)) {
        Write-Log "Preparar acesso remoto exige Administrador. Abra o script como administrador e repita." -Type Error
        return
    }
    # Simulação: -WhatIf do script/GUI não define $WhatIfPreference; Test-ModoSimulacao cobre os três caminhos.
    $simular = Test-ModoSimulacao
    $ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $pwsh7 = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
    $falhas = 0
    Write-Log "Iniciando a preparação do acesso remoto..." -Type Info

    # 1. Política de execução do usuário (RemoteSigned; Unrestricted permanente é proibido).
    #    O escopo CurrentUser é separado entre o Windows PowerShell 5.1 (registro) e o 7 (json): grava nos dois.
    if ($simular) {
        Write-Log "Simulação: definiria a política de execução do usuário como RemoteSigned (5.1 e 7)." -Type Info
    } elseif ($PSCmdlet.ShouldProcess("Política de execução (CurrentUser)", "definir RemoteSigned")) {
        try {
            Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force -ErrorAction Stop
            foreach ($outro in @($ps51, $pwsh7)) {
                if ((Test-Path -LiteralPath $outro) -and ($outro -ne (Get-Process -Id $PID).Path)) {
                    & $outro -NoProfile -Command "Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force" 2>$null
                }
            }
            Write-Log "Política de execução do usuário: RemoteSigned." -Type Success
        } catch {
            # Com -ExecutionPolicy Bypass na janela, o Windows grava a política mas avisa de escopo mais específico.
            if ($_.FullyQualifiedErrorId -match 'ExecutionPolicyOverride' -or $_.Exception.Message -match '(sobrescrit|substitu|overrid)') {
                Write-Log "Política RemoteSigned gravada (o aviso de escopo mais específico é esperado)." -Type Info
            } else {
                Write-Log "Não consegui gravar a política de execução: $($_.Exception.Message)" -Type Warning
            }
        }
    }

    # 2. Redes conectadas como Privadas
    if ($simular) {
        Write-Log "Simulação: colocaria as redes Públicas como Privadas." -Type Info
    } elseif ($PSCmdlet.ShouldProcess("Redes conectadas", "marcar como Privadas")) {
        try {
            $publicas = @(Get-NetConnectionProfile -ErrorAction Stop | Where-Object { $_.NetworkCategory -eq 'Public' })
            foreach ($p in $publicas) {
                Set-NetConnectionProfile -InterfaceIndex $p.InterfaceIndex -NetworkCategory Private -ErrorAction Stop
                Write-Log "Rede '$($p.Name)' colocada como Privada." -Type Info
            }
            if ($publicas.Count -eq 0) { Write-Log "Nenhuma rede Pública conectada." -Type Info }
        } catch {
            Write-Log "Não consegui ajustar o perfil das redes: $($_.Exception.Message)" -Type Warning
        }
    }

    # 3. WinRM + firewall (endpoint do Windows PowerShell 5.1 e, se for o caso, do PowerShell 7)
    $remotoCmd = 'Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null'
    if ($simular) {
        Write-Log "Simulação: ligaria o WinRM, liberaria o firewall e registraria os endpoints (5.1 e 7)." -Type Info
    } elseif ($PSCmdlet.ShouldProcess("WinRM", "ligar e abrir o firewall (Enable-PSRemoting)")) {
        try {
            Set-Service -Name WinRM -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service -Name WinRM -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $ps51) {
                & $ps51 -NoProfile -Command $remotoCmd
                if ($LASTEXITCODE -ne 0) { throw "Enable-PSRemoting no Windows PowerShell 5.1 terminou com código $LASTEXITCODE." }
            }
            Write-Log "Acesso remoto (WinRM) ligado e firewall liberado (endpoint do 5.1)." -Type Success
        } catch {
            $falhas++
            Write-Log "Falha ao ligar o acesso remoto: $($_.Exception.Message)" -Type Error
        }
    }

    # 4. PowerShell 7 (instala/atualiza e registra o endpoint dele, que só existe depois da instalação)
    if (-not $SemPowerShell7) {
        Update-PowerShell -WhatIf:$simular
        # O winget devolve -1978335189 quando já está atualizado; zera para a GUI não marcar erro.
        if ($LASTEXITCODE -eq -1978335189) { $global:LASTEXITCODE = 0 }
        if (-not $simular -and (Test-Path -LiteralPath $pwsh7)) {
            try {
                & $pwsh7 -NoProfile -Command $remotoCmd
                if ($LASTEXITCODE -ne 0) { throw "Enable-PSRemoting no PowerShell 7 terminou com código $LASTEXITCODE." }
                Write-Log "Endpoint do PowerShell 7 registrado para acesso remoto." -Type Success
            } catch {
                $falhas++
                Write-Log "Falha ao registrar o endpoint do PowerShell 7: $($_.Exception.Message)" -Type Error
            }
        }
    }

    # 5. TrustedHosts (opcional)
    $alvos = New-Object System.Collections.Generic.List[string]
    foreach ($t in ($TrustedHosts -split '[,;\s]+')) { if ($t) { $alvos.Add($t) } }
    if ($FaixaLocal -or ($alvos.Count -eq 0 -and -not $PSBoundParameters.ContainsKey('TrustedHosts') -and (Test-ConsoleInterativoSupremo))) {
        if (-not $FaixaLocal) {
            $resp = Read-Host "TrustedHosts: digite hosts/IPs/faixas separados por vírgula (ex.: NOTE-01,192.168.1.*), L = faixa da rede atual, vazio = pular"
            # "L" vale sozinho ou dentro da lista (ex.: "L, NOTE-01"); os demais itens seguem para validação
            foreach ($t in ($resp -split '[,;\s]+')) {
                if ($t -match '^[Ll]$') { $FaixaLocal = $true } elseif ($t) { $alvos.Add($t) }
            }
        }
    }
    if ($FaixaLocal) {
        try {
            $cfg = Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.IPv4DefaultGateway -and $_.IPv4Address } | Select-Object -First 1
            $ip = [string]@($cfg.IPv4Address.IPAddress)[0]
            if ($ip -match '^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$') { $alvos.Add("$($Matches[1]).*"); Write-Log "Faixa da rede atual: $($Matches[1]).*" -Type Info }
            else { Write-Log "Não consegui descobrir a faixa da rede atual." -Type Warning }
        } catch { Write-Log "Não consegui descobrir a faixa da rede atual: $($_.Exception.Message)" -Type Warning }
    }

    if ($alvos.Count -eq 0) {
        Write-Log "TrustedHosts não alterado (nada informado)." -Type Info
    } else {
        $validos = New-Object 'System.Collections.Generic.List[string]'
        $vistos = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($a in $alvos) {
            if (($a -replace '[*.:]', '') -eq '') { Write-Log "Recusado: '$a' autorizaria qualquer máquina. Informe hosts ou faixas com parte fixa (ex.: 192.168.1.*)." -Type Error }
            elseif ($a -notmatch '^[A-Za-z0-9_.*:-]+$') { Write-Log "Entrada ignorada (caracteres inválidos): $a" -Type Warning }
            elseif ($vistos.Add($a)) { $validos.Add($a) }
        }
        if ($validos.Count -gt 0 -and $simular) {
            Write-Log "Simulação: incluiria no TrustedHosts: $($validos -join ', ')." -Type Info
        } elseif ($validos.Count -gt 0 -and $PSCmdlet.ShouldProcess("TrustedHosts", "incluir: $($validos -join ', ')")) {
            try {
                Start-Service -Name WinRM -ErrorAction SilentlyContinue
                $atual = @(([string](Get-Item -Path WSMan:\localhost\Client\TrustedHosts -ErrorAction Stop).Value) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                if ($atual -contains '*') { Write-Log "Atenção: o TrustedHosts deste notebook já contém '*' (qualquer máquina)." -Type Warning }
                $novos = @($validos | Where-Object { $atual -notcontains $_ })
                if ($novos.Count -gt 0) {
                    # -Concatenate preserva o que já estava autorizado
                    Set-Item -Path WSMan:\localhost\Client\TrustedHosts -Value ($novos -join ',') -Concatenate -Force -ErrorAction Stop
                    Write-Log "TrustedHosts: incluído(s) $($novos -join ', ')." -Type Success
                } else {
                    Write-Log "TrustedHosts: já estavam autorizados ($($validos -join ', '))." -Type Info
                }
                Write-Log ("TrustedHosts agora: " + [string](Get-Item -Path WSMan:\localhost\Client\TrustedHosts).Value) -Type Info
            } catch {
                $falhas++
                Write-Log "Falha ao ajustar o TrustedHosts: $($_.Exception.Message)" -Type Error
            }
        }
    }
    if ($simular) { Write-Log "Simulação do acesso remoto concluída (nada foi alterado)." -Type Info }
    elseif ($falhas -gt 0) { Write-Log "Preparação do acesso remoto terminou com $falhas falha(s); veja os erros acima." -Type Warning }
    else { Write-Log "Preparação do acesso remoto concluída." -Type Success }
}

function Show-NetworkMenu {
    Show-MenuSupremo -Titulo 'MENU: REDE E OUTROS' -Itens @(
        @{ Tecla = 'A'; Rotulo = 'Adicionar Rede Wi-Fi'; Acao = { Add-WiFiNetwork } }
        @{ Tecla = 'B'; Rotulo = 'Configurar DNS Google/Cloudflare'; Acao = { Set-DnsGoogleCloudflare } }
        @{ Tecla = 'C'; Rotulo = 'Desativar IPv6'; Acao = { Disable-IPv6 } }
        @{ Tecla = 'D'; Rotulo = 'Executar Todos os Ajustes de Rede Avançados'; Acao = { Invoke-All-NetworkAdvanced } }
        @{ Tecla = 'E'; Rotulo = 'Instalar Impressoras de Rede'; Acao = { Install-NetworkPrinters } }
        @{ Tecla = 'F'; Rotulo = 'Limpar Cache ARP'; Acao = { Clear-ARP } }
        @{ Tecla = 'G'; Rotulo = 'Limpar Cache DNS'; Acao = { Clear-DNS } }
        @{ Tecla = 'H'; Rotulo = 'Limpar Spooler de Impressão'; Acao = { Clear-PrintSpooler } }
        @{ Tecla = 'I'; Rotulo = 'Mostrar Informações de Rede'; Acao = { Show-NetworkInfo } }
        @{ Tecla = 'J'; Rotulo = 'Testar Velocidade da Internet'; Acao = { Test-InternetSpeed } }
        @{ Tecla = 'K'; Rotulo = 'Resetar Google Drive Desktop (destrutivo)'; Cor = 'Yellow'; Acao = { Reset-GoogleDriveDesktop } }
        @{ Tecla = 'L'; Rotulo = 'Preparar Acesso Remoto e TrustedHosts'; Acao = { Initialize-AcessoRemoto } }
        @{ Tecla = 'Z'; Rotulo = 'Rotina Completa (Executa todas as opções relacionadas)'; Cor = 'Green'; Acao = { Invoke-NetworkUtilities } }
        @{ Tecla = 'X'; Rotulo = 'Voltar ao menu anterior'; Cor = 'Red' }
    )
}

function Show-ExternalScriptsMenu {
    Show-MenuSupremo -Titulo 'SCRIPTS EXTERNOS' -Estilo Colchete -Itens @(
        @{ Tecla = 'A'; Rotulo = 'Atualizar Script Supremo pela URL'; Acao = { Update-ScriptFromCloud } }
        @{ Tecla = 'B'; Rotulo = 'Executar Chris Titus Toolbox'; Acao = { Invoke-ChrisTitusToolbox } }
        @{ Tecla = 'C'; Rotulo = 'Rodar Ativador get.activated.win'; Acao = { Invoke-WindowsActivator } }
        @{ Tecla = 'X'; Rotulo = 'Voltar'; Cor = 'Red' }
    )
}

function Show-RestoreMenu {
    Show-MenuSupremo -Titulo 'RESTAURAR / BACKUP' -Estilo Colchete -Itens @(
        @{ Tecla = 'A'; Rotulo = 'Backup do Registro'; Acao = { Backup-Registry } }
        @{ Tecla = 'B'; Rotulo = 'Criar ponto de restauração'; Acao = { New-SystemRestorePoint } }
        @{ Tecla = 'C'; Rotulo = 'Desfazer Reforço de Privacidade Agressivo'; Acao = { Undo-PrivacyHardening } }
        @{ Tecla = 'D'; Rotulo = 'Reabilitar notificações Action Center'; Acao = { Grant-ActionCenter-Notifications } }
        @{ Tecla = 'E'; Rotulo = 'Reinstalar Apps essenciais'; Acao = { Restore-BloatwareSafe } }
        @{ Tecla = 'F'; Rotulo = 'Reinstalar OneDrive'; Acao = { Restore-OneDrive } }
        @{ Tecla = 'G'; Rotulo = 'Restaurar configurações visuais'; Acao = { Restore-VisualPerformanceDefault } }
        @{ Tecla = 'H'; Rotulo = 'Restaurar IPv6'; Acao = { Restore-DefaultIPv6 } }
        @{ Tecla = 'I'; Rotulo = 'Restaurar macros Office'; Acao = { Restore-OfficeMacros } }
        @{ Tecla = 'J'; Rotulo = 'Restaurar menu de contexto clássico'; Acao = { Enable-ClassicContextMenu } }
        @{ Tecla = 'K'; Rotulo = 'Restaurar Registro (pasta)'; Acao = { Restore-Registry } }
        @{ Tecla = 'L'; Rotulo = 'Restaurar Registro a partir de Backup (pasta)'; Acao = { Restore-Registry-FromBackup } }
        @{ Tecla = 'M'; Rotulo = 'Restaurar TODOS os Padrões do Sistema (reverte tweaks)'; Acao = { Restore-SystemDefaults } }
        @{ Tecla = 'N'; Rotulo = 'Restaurar UAC padrão'; Acao = { Restore-DefaultUAC } }
        # Preserva o comportamento antigo do "Restaurações" do menu principal (antes chamava Invoke-Undo direto).
        @{ Tecla = 'Z'; Rotulo = 'Desfazer Tudo (Rotina completa de Restauração)'; Cor = 'Green'; Acao = { Invoke-Undo } }
        @{ Tecla = 'X'; Rotulo = 'Voltar'; Cor = 'Red' }
    )
}

function Show-UtilitiesMenu {
    do {
        Clear-Host
Write-Log "=============================================" -Type Info
Write-Log "       MENU DE UTILITÁRIOS DO SISTEMA        " -Type Info
Write-Log "=============================================" -Type Info
        Write-Log "Exibindo menu de Utilitários do Sistema..." Blue

Write-Log " A. Executar Todas as Tarefas de Otimização (Sequência)" -Type Success
Write-Log " B. Gerenciar Bloatware"
Write-Log " C. Limpeza e Otimização de Disco"
Write-Log " D. Aplicar Otimizações de Desempenho e Privacidade"
Write-Log " E. Desativar Cortana e Pesquisa Online"
Write-Log "`n X. Voltar ao Menu Principal"
Write-Log "=============================================" -Type Info

        $key = Read-MenuKey
        Write-Log "Opção escolhida no menu de Utilitários: $key" Blue

        switch ($key) {
            'A' {
Write-Log "Executando: Todas as Tarefas de Otimização..." -Type Warning
                Invoke-BloatwareReview

                Remove-OneDrive-AndRestoreFolders
                Invoke-Cleanup
                
                Grant-PrivacyTweaks
                Grant-ControlPanelTweaks
                Grant-ExtraTweaks
                Disable-Cortana-AndSearch
                Show-PersonalizationTweaksMenu # NOVO: CHAMA O MENU DE PERSONALIZAÇÃO COMPLETO
Write-Log "Todas as Tarefas de Otimização Concluídas!" -Type Success
                [Console]::ReadKey($true) | Out-Null
            }
            'B' {
                do {
                    Clear-Host
Write-Log "=============================================" -Type Info
Write-Log "       SUBMENU DE GERENCIAMENTO DE BLOATWARE        " -Type Info
Write-Log "=============================================" -Type Info
                    Write-Log "Exibindo submenu de Bloatware..." Blue

Write-Log " A. Remover Bloatware (Todos em sequência)"
Write-Log " B. Remover Aplicativos Pré-instalados (Bloatware)"
Write-Log " C. Remover OneDrive e Restaurar Pastas"
Write-Log "`n X. Voltar ao Menu Anterior"
Write-Log "=============================================" -Type Info

                    $subChoice = Read-MenuKey
                    Write-Log "Opção escolhida no submenu de Bloatware: $subChoice" Blue

                    switch ($subChoice) {
                        'A' {
Write-Log "Executando: Remover Bloatware (Todos em sequência)..." -Type Warning
                            Invoke-BloatwareReview

                            Remove-OneDrive-AndRestoreFolders
Write-Log "Remoção de Bloatware Concluída!" -Type Success
                            [Console]::ReadKey($true) | Out-Null
                        }
                        'B' { Invoke-BloatwareReview
; Show-SuccessMessage }
                        'C' { Remove-OneDrive-AndRestoreFolders; Show-SuccessMessage }
                        'x' { return }
                        'X' { return }
                        default {
Write-Log "`nOpção inválida! Pressione qualquer tecla para continuar." -Type Error
                            [Console]::ReadKey($true) | Out-Null
                        }
                    }
                } while ($true)
            }
            'C' {
                do {
                    Clear-Host
Write-Log "=============================================" -Type Info
Write-Log "      SUBMENU DE LIMPEZA E OTIMIZAÇÃO DE DISCO      " -Type Info
Write-Log "=============================================" -Type Info
                    Write-Log "Exibindo submenu de Limpeza e Otimização..." Blue

Write-Log " A. Executar Todas as Tarefas de Limpeza e Otimização"
Write-Log " B. Limpeza de Arquivos Temporários"
Write-Log " C. Desfragmentar/Otimizar Drives"
Write-Log "`n X. Voltar ao Menu Anterior"
Write-Log "=============================================" -Type Info

                    $subChoice = Read-MenuKey
                    Write-Log "Opção escolhida no submenu de Limpeza: $subChoice" Blue

                    switch ($subChoice) {
                        'A' {
Write-Log "Executando: Todas as Tarefas de Limpeza e Otimização..." -Type Warning
                            Invoke-Cleanup
                            
Write-Log "Limpeza e Otimização Concluídas!" -Type Success
                            [Console]::ReadKey($true) | Out-Null
                        }
                        'B' { Invoke-Cleanup; Show-SuccessMessage }
                        'C' { ; Show-SuccessMessage }
                        'x' { return }
                        'X' { return }
                        default {
Write-Log "`nOpção inválida! Pressione qualquer tecla para continuar." -Type Error
                            [Console]::ReadKey($true) | Out-Null
                        }
                    }
                } while ($true)
            }
            'D' { # Otimizações de Desempenho e Privacidade
                do {
                    Clear-Host
Write-Log "=============================================" -Type Info
Write-Log "    SUBMENU DE OTIMIZAÇÕES DE DESEMPENHO E PRIVACIDADE    " -Type Info
Write-Log "=============================================" -Type Info
                    Write-Log "Exibindo submenu de Otimizações de Desempenho e Privacidade..." Blue

Write-Log " A. Aplicar Todas as Otimizações de Desempenho e Privacidade"
Write-Log " B. Aplicar Tweaks de Privacidade"
Write-Log " C. Ajustar Painel de Controle e Explorer"
Write-Log " D. Aplicar Tweaks Extras"
Write-Log " E. Outros Ajustes e Personalização" -Type Success
Write-Log "`n X. Voltar ao Menu Anterior"
Write-Log "=============================================" -Type Info

                    $subChoice = Read-MenuKey
                    Write-Log "Opção escolhida no submenu de Desempenho e Privacidade: $subChoice" Blue

                    switch ($subChoice) {
                        'A' {
Write-Log "Executando: Todas as Otimizações de Desempenho e Privacidade..." -Type Warning
                            Grant-PrivacyTweaks
                            Grant-ControlPanelTweaks
                            Grant-ExtraTweaks
                            Show-PersonalizationTweaksMenu # NOVO: CHAMA O MENU DE PERSONALIZAÇÃO COMPLETO
Write-Log "Otimizações de Desempenho e Privacidade Concluídas!" -Type Success
                            [Console]::ReadKey($true) | Out-Null
                        }
                        'B' { Grant-PrivacyTweaks; Show-SuccessMessage }
                        'C' { Grant-ControlPanelTweaks; Show-SuccessMessage }
                        'D' { Grant-ExtraTweaks; Show-SuccessMessage }
                        'E' { Show-PersonalizationTweaksMenu }
                        'x' { return }
                        'X' { return }
                        default {
Write-Log "`nOpção inválida! Pressione qualquer tecla para continuar." -Type Error
                            [Console]::ReadKey($true) | Out-Null
                        }
                    }
                } while ($true)
            }
            'E' { Disable-Cortana-AndSearch; Show-SuccessMessage }
            'x' { return }
            'X' { return }
            default {
Write-Log "`nOpção inválida! Pressione qualquer tecla para continuar." -Type Error
                [Console]::ReadKey($true) | Out-Null
            }
        }
    } while ($true)
}

function Show-CleanupMenu {
    Show-MenuSupremo -Titulo 'MENU: LIMPEZA E OTIMIZAÇÃO' -Itens @(
        @{ Tecla = 'A'; Rotulo = 'Agendar ChkDsk no Reboot'; Acao = { New-ChkDsk } }
        @{ Tecla = 'B'; Rotulo = 'Backup do Registro'; Acao = { Backup-Registry } }
        @{ Tecla = 'C'; Rotulo = 'Desativar Cortana e Pesquisa'; Acao = { Disable-Cortana-AndSearch } }
        @{ Tecla = 'D'; Rotulo = 'Desativar SMBv1'; Acao = { Disable-SMBv1 } }
        @{ Tecla = 'E'; Rotulo = 'Iniciar Verificação DISM'; Acao = { Invoke-DISM-Scan } }
        @{ Tecla = 'F'; Rotulo = 'Iniciar Verificação SFC'; Acao = { Invoke-SFC-Scan } }
        # Deleta arquivos de 0 byte e pastas vazias (só em %TEMP%/Windows\Temp).
        @{ Tecla = 'G'; Rotulo = 'Limpar Arquivos e Pastas Vazias (Temp)'; Acao = { Clear-EmptyFilesAndFolders } }
        @{ Tecla = 'H'; Rotulo = 'Limpar Arquivos Temporários'; Acao = { Clear-TemporaryFiles } }
        @{ Tecla = 'I'; Rotulo = 'Limpar Cache do Windows Update'; Acao = { Clear-WUCache } }
        @{ Tecla = 'J'; Rotulo = 'Limpar Prefetch'; Acao = { Clear-Prefetch } }
        @{ Tecla = 'K'; Rotulo = 'Limpar WinSxS (Limpeza de Componentes)'; Acao = { Clear-WinSxS } }
        @{ Tecla = 'L'; Rotulo = 'Limpeza Profunda do Sistema'; Acao = { Clear-DeepSystemCleanup } }
        # Fora da Rotina Completa (Z) de propósito: requer revisão humana.
        @{ Tecla = 'M'; Rotulo = 'Remover Arquivos Duplicados (move p/ revisão por padrão, com backup)'; Acao = { Remove-DuplicateFiles } }
        @{ Tecla = 'N'; Rotulo = 'Remover Pasta Windows.old'; Acao = { Remove-WindowsOld } }
        @{ Tecla = 'Z'; Rotulo = 'Rotina Completa (Executa todas as opções relacionadas)'; Cor = 'Green'; Acao = { Invoke-Cleanup } }
        @{ Tecla = 'X'; Rotulo = 'Voltar ao menu anterior'; Cor = 'Red' }
    )
}

function Show-BloatwareMenu {
    Show-MenuSupremo -Titulo 'MENU: PRIVACIDADE E SEGURANÇA' -Itens @(
        @{ Tecla = 'A'; Rotulo = 'Aplicar Endurecimento de Privacidade Agressivo'; Acao = { Enable-PrivacyHardening } }
        @{ Tecla = 'B'; Rotulo = 'Aplicar Prevenção de Bloatware e Privacidade'; Acao = { Grant-PrivacyAndBloatwarePrevention } }
        @{ Tecla = 'C'; Rotulo = 'Desativar Serviços Desnecessários'; Acao = { Disable-UnnecessaryServices } }
        @{ Tecla = 'E'; Rotulo = 'Desativar Windows Recall'; Acao = { Disable-WindowsRecall } }
        @{ Tecla = 'F'; Rotulo = 'Forçar Remoção Completa do OneDrive'; Acao = { Remove-OneDrive-AndRestoreFolders } }
        @{ Tecla = 'H'; Rotulo = 'Reforçar Segurança de Macros do Office'; Acao = { Grant-HardenOfficeMacros } }
        # Varredura com seleção: cobre apps pré-instalados, Copilot, etc.
        @{ Tecla = 'I'; Rotulo = 'Remover Aplicativos Pré-instalados (varredura com seleção)'; Acao = { Invoke-BloatwareReview } }
        @{ Tecla = 'Z'; Rotulo = 'Rotina Completa (Executa todas as opções relacionadas)'; Cor = 'Green'; Acao = { Invoke-Bloatware } }
        @{ Tecla = 'X'; Rotulo = 'Voltar ao menu anterior'; Cor = 'Red' }
    )
}

function Show-SystemPerformanceMenu {
    Show-MenuSupremo -Titulo 'MENU: SISTEMA E DESEMPENHO' -Itens @(
        @{ Tecla = 'A'; Rotulo = 'Ajustar Efeitos Visuais para Desempenho'; Acao = { Set-VisualPerformance } }
        @{ Tecla = 'B'; Rotulo = 'Criar Ponto de Restauração do Sistema'; Acao = { New-SystemRestorePoint } }
        @{ Tecla = 'C'; Rotulo = 'Definir Plano de Energia Otimizado'; Acao = { Set-OptimizedPowerPlan } }
        @{ Tecla = 'D'; Rotulo = 'Otimizar Desempenho do Explorer'; Acao = { Optimize-ExplorerPerformance } }
        @{ Tecla = 'E'; Rotulo = 'Realizar Otimizações Gerais do Sistema'; Acao = { Grant-SystemOptimizations } }
        @{ Tecla = 'Z'; Rotulo = 'Rotina Completa (Executa todas as opções relacionadas)'; Cor = 'Green'; Acao = { Invoke-Tweaks } }
        @{ Tecla = 'X'; Rotulo = 'Voltar ao menu anterior'; Cor = 'Red' }
    )
}

function Show-WindowsFeaturesMenu {
    do {
        Clear-Host
        Write-Host "`n[RECURSOS DO WINDOWS]" -ForegroundColor Cyan
        Write-Host " A) Remover Copilot"
        Write-Host " B) Desativar Recall"
        Write-Host " C) Aplicar plano de energia otimizado"
        Write-Host " X) Voltar"
        $key = [string]::Concat($Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown").Character).ToUpper()
        switch ($key) {
            'A' { Invoke-BloatwareReview}
            'B' { Disable-WindowsRecall }
            'C' { Set-OptimizedPowerPlan }
            'X' { return }
        }
        Show-SuccessMessage
    } while ($true)
}

# === MENU PRINCIPAL ===

function Show-MainMenu {
    do {
        Clear-Host
        Write-Host "=============================================" -ForegroundColor Cyan
        Write-Host " SCRIPT DE MANUTENÇÃO WINDOWS - MENU PRINCIPAL" -ForegroundColor Cyan
        Write-Host "=============================================" -ForegroundColor Cyan
        Write-Host " A) Configurações Avançadas" -ForegroundColor Yellow
        Write-Host " B) Diagnósticos" -ForegroundColor Yellow
        Write-Host " C) Instalação e Ferramentas" -ForegroundColor Yellow
        Write-Host " D) Interface Gráfica (GUI)" -ForegroundColor Magenta
        Write-Host " E) Limpeza e Otimização" -ForegroundColor Yellow
		Write-Host " F) Privacidade e Segurança" -ForegroundColor Yellow
		Write-Host " G) Rede e Outros" -ForegroundColor Yellow
        Write-Host " H) Restaurações" -ForegroundColor Yellow
        Write-Host " I) Rotina Colégio" -ForegroundColor Green
        Write-Host " J) Scripts Externos" -ForegroundColor Yellow
        Write-Host " K) Sistema e Desempenho" -ForegroundColor Yellow
		Write-Host " R) Reiniciar" -ForegroundColor Blue
        Write-Host " S) Desligar" -ForegroundColor Blue
        Write-Host " X) Sair" -ForegroundColor Red
        Write-Host "==============================================="

        $key = Read-MenuKey
        switch ($key) {
            'A' { Show-AdvancedSettingsMenu }
            'B' { Show-DiagnosticsMenu }  # NOVO: menu de Diagnósticos (antes órfão, inalcançável)
            'C' { Show-AppsMenu } # Mapeado para o antigo "Aplicativos"
            'D' { Show-Gui }              # NOVO: abre a interface grafica (WPF)
            'E' { Show-CleanupMenu }      # NOVO: menu de Limpeza e Otimização (antes órfão, inalcançável)
			'F' { Show-BloatwareMenu } # Mapeado para o antigo "Remoção de Bloatware"
			'G' { Show-NetworkMenu } # Mapeado para o antigo "Rede e Impressoras"
			'H' { Show-RestoreMenu } # Antes: Invoke-Undo. Agora abre o menu completo de Restauração; a rotina "Desfazer Tudo" (Invoke-Undo) virou a opção Z lá dentro.
			'I' { Invoke-Colegio }
			'J' { Show-ExternalScriptsMenu }
			'K' { Show-SystemPerformanceMenu } # Mapeado para a função de desempenho
            'R' {
                Write-Host 'Reiniciando o sistema...' -ForegroundColor Cyan
                Restart-Computer -Force
                # O script será encerrado aqui, pois o computador será reiniciado.
            }
            'S' {
                Write-Host 'Desligando o sistema...' -ForegroundColor Cyan
                Stop-Computer -Force
                # O script será encerrado aqui, pois o computador será desligado.
            }
            'X' {
                Write-Host "Saindo do script. Pressione qualquer tecla para fechar..." -ForegroundColor Magenta
                [void][System.Console]::ReadKey($true) # Espera por qualquer tecla
                return # Sai da função Show-MainMenu
            }
            default {
                Write-Host 'Opção inválida. Pressione qualquer tecla para continuar...' -ForegroundColor Yellow
                $null = Read-MenuKey # Espera por qualquer tecla
            }
        }
    } while ($true)
}

# -------------------------------------------------------------------------
# 🔧 Função principal: ponto de entrada do script
function Start-ScriptSupremo {
    Write-Log "`n🛠️ Iniciando o Script Supremo de Manutenção v$($ScriptConfig.Version)..." -Type Info

    try {
        Show-EnvironmentCheck

        if ($Unattended) {
            # Checado ANTES de $Gui de proposito: -Gui e' $true por padrao, entao sem
            # essa ordem uma automacao com -Unattended (ex.: tarefa agendada) abriria uma
            # janela em vez de rodar silenciosa.
            Write-Log "🤖 Modo desatendido: executando a Rotina Colégio sem menu..." -Type Warning
            Invoke-Colegio
            Show-CleanupReport
            return
        }

        if ($Gui) {
            # Ligado por padrao: ao carregar o script (local ou via irm | iex, sem argumentos),
            # a GUI ja abre direto. Use -Gui:$false pra cair no menu de texto classico.
            Show-Gui
            return
        }

        Write-Log "⚙️ Chamando o menu principal..." -Type Warning
        Show-MainMenu
    } catch {
        Write-Log "❌ Erro ao executar o menu principal: $($_.Exception.Message)" -Type Error
    }
}

# -------------------------------------------------------------------------
# 🔧 FUNÇÕES AUXILIARES
# -------------------------------------------------------------------------

function Grant-WriteProgress {
    [CmdletBinding()]
    param(
        [string]$Activity,
        [string]$Status,
        [int]$PercentComplete,
        # Tolera argumentos posicionais extras de chamadores antigos (ignorados)
        [Parameter(ValueFromRemainingArguments = $true)]$Resto
    )
    # Em modo WhatIf não exibe Write-Progress para não poluir a saída de debug.
    if (-not $WhatIfPreference) {
        Write-Progress -Activity $Activity -Status $Status -PercentComplete $PercentComplete
    }
}

# Alias de Grant-WriteProgress para as chamadas antigas (mesma lógica).
function Safe-WriteProgress {
    param(
        [string]$Activity,
        [string]$Status,
        [int]$PercentComplete
    )
    Grant-WriteProgress -Activity $Activity -Status $Status -PercentComplete $PercentComplete
}

function Grant-TrackProgress {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Activity,
        [Parameter(Mandatory=$true)][int]$CurrentStep,
        [Parameter(Mandatory=$true)][int]$TotalSteps
    )
    try {
        $percent = [math]::Min(100, ([math]::Max(0, $CurrentStep) / $TotalSteps) * 100)
        Grant-WriteProgress -Activity $Activity -Status "Etapa $CurrentStep de $TotalSteps" -PercentComplete $percent -ErrorAction Stop
        Write-Log -Message "Progresso de '$Activity': $percent% (Etapa $CurrentStep/$TotalSteps)." -Type Debug
    } catch {
        Write-Log -Message "Erro ao atualizar progresso para '$Activity': $($_.Exception.Message)" -Type Warning
    }
}

function Restart-Explorer {
    Write-Log "Reiniciando Windows Explorer..." -Type Info
    try {
        Stop-Process -Name "explorer" -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        Start-Process -FilePath "explorer.exe" -ErrorAction SilentlyContinue
        Write-Log "Windows Explorer reiniciado." -Type Success
    } catch {
        Write-Log "Erro ao reiniciar Explorer: $($_.Exception.Message)" -Type Error
    }
}

function New-FolderForced {
    param([string]$Path)
    try {
        if (-not (Test-Path $Path)) {
            New-Item -Path $Path -ItemType Directory -Force | Out-Null
        }
    } catch {
	Write-Log "Erro ao criar pasta ${Path}: $($_.Exception.Message)" -Type Error
    }
}

function Test-CommandExists {
    param([string]$Command)
    return $null -ne (Get-Command $Command -ErrorAction SilentlyContinue)
}

# -------------------------------------------------------------------------
# HELPERS (pré-flight, relatório e leitura de menu padronizada)
# -------------------------------------------------------------------------

# Leitor único de tecla de menu: devolve o caractere em MAIÚSCULO.
function Read-MenuKey {
    return [string]::Concat($Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown").Character).ToUpper()
}

# Motor único dos menus de texto: desenha o título e as linhas, lê a tecla e executa a ação do item.
# Itens: Tecla, Rotulo, Cor (opcional), Acao (scriptblock; sem Acao = "Voltar") e Sucesso (padrão $true).
# Estilo Moldura: título dentro de moldura, borda final, Show-SuccessMessage após cada ação com Sucesso
#   e aviso de opção inválida. Estilo Colchete: título "[TÍTULO]", sem borda final nem aviso; o
#   Show-SuccessMessage roda após qualquer tecla que não seja "Voltar" (inclusive tecla desconhecida).
function Show-MenuSupremo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Titulo,
        [ValidateSet('Moldura', 'Colchete')][string]$Estilo = 'Moldura',
        [Parameter(Mandatory)][object[]]$Itens
    )
    $borda = '=' * 45
    do {
        Clear-Host
        Write-Host $borda -ForegroundColor Cyan
        if ($Estilo -eq 'Colchete') { Write-Host "`n[$Titulo]" -ForegroundColor Cyan }
        else { Write-Host " $Titulo" -ForegroundColor Cyan }
        Write-Host $borda -ForegroundColor Cyan
        foreach ($item in $Itens) {
            $linha = " $($item.Tecla)) $($item.Rotulo)"
            if ($item.Cor) { Write-Host $linha -ForegroundColor $item.Cor } else { Write-Host $linha }
        }
        if ($Estilo -eq 'Moldura') { Write-Host $borda -ForegroundColor Cyan }

        $key = Read-MenuKey
        $escolhido = $null
        foreach ($item in $Itens) { if ($item.Tecla -eq $key) { $escolhido = $item; break } }

        if ($null -eq $escolhido) {
            if ($Estilo -eq 'Moldura') {
                Write-Host 'Opção inválida. Pressione qualquer tecla para continuar...' -ForegroundColor Yellow
                $null = Read-MenuKey
            } else {
                Show-SuccessMessage
            }
        } elseif ($null -eq $escolhido.Acao) {
            return
        } else {
            & $escolhido.Acao
            if ($Estilo -eq 'Colchete' -or $escolhido.Sucesso -ne $false) { Show-SuccessMessage }
        }
    } while ($true)
}

# Espaço livre (GB) no drive informado (padrão: drive do sistema).
function Get-FreeSpaceGB {
    param([string]$Drive = $env:SystemDrive)
    try {
        $name = $Drive.TrimEnd(':', '\')
        $d = Get-PSDrive -Name $name -ErrorAction Stop
        return [math]::Round($d.Free / 1GB, 2)
    } catch { return $null }
}

# Verificação de ambiente antes do menu: não altera nada, só informa.
function Show-EnvironmentCheck {
    Write-Log "=== Verificação de ambiente (pré-flight) ===" -Type Info
    $os = [Environment]::OSVersion.Version
    Write-Log ("SO: Windows build {0} | Windows 11: {1}" -f $os.Build, $(if ($IsWindows11) { 'sim' } else { 'não' })) -Type Info

    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Write-Log ("Administrador: {0}" -f $(if ($isAdmin) { 'sim' } else { 'NÃO' })) -Type $(if ($isAdmin) { 'Success' } else { 'Error' })

    $winget = [bool](Get-Command winget -ErrorAction SilentlyContinue)
    Write-Log ("winget disponível: {0}" -f $(if ($winget) { 'sim' } else { 'não (instalação de apps/drivers via winget indisponível)' })) -Type $(if ($winget) { 'Success' } else { 'Warning' })

    $pswu = [bool](Get-Module -ListAvailable -Name PSWindowsUpdate -ErrorAction SilentlyContinue)
    Write-Log ("Módulo PSWindowsUpdate: {0}" -f $(if ($pswu) { 'instalado' } else { 'ausente (será instalado sob demanda)' })) -Type Info

    $srAtiva = $false
    try { Get-ComputerRestorePoint -ErrorAction Stop | Out-Null; $srAtiva = $true } catch { $srAtiva = $false }
    Write-Log ("Proteção do Sistema (restauração): {0}" -f $(if ($srAtiva) { 'ativa' } else { 'possivelmente desativada — pontos de restauração podem falhar' })) -Type $(if ($srAtiva) { 'Success' } else { 'Warning' })

    $rebootPendente = (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") -or `
                      (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
    if ($rebootPendente) { Write-Log "Há uma reinicialização pendente do Windows — recomendável reiniciar antes de continuar." -Type Warning }

    $global:FreeSpaceBaselineGB = Get-FreeSpaceGB
    if ($null -ne $global:FreeSpaceBaselineGB) {
        Write-Log ("Espaço livre em {0}: {1} GB" -f $env:SystemDrive, $global:FreeSpaceBaselineGB) -Type Info
    }
    Write-Log "===========================================" -Type Info
}

# Relatório final de espaço liberado (compara com a baseline capturada no pré-flight).
function Show-CleanupReport {
    $depois = Get-FreeSpaceGB
    if ($null -ne $global:FreeSpaceBaselineGB -and $null -ne $depois) {
        $delta = [math]::Round($depois - $global:FreeSpaceBaselineGB, 2)
        $msg = if ($delta -ge 0) { "Espaço liberado: $delta GB (de $($global:FreeSpaceBaselineGB) GB para $depois GB livres)" }
               else { "Espaço livre variou em $delta GB (de $($global:FreeSpaceBaselineGB) GB para $depois GB)" }
        Write-Log "=== Relatório final ===" -Type Success
        Write-Log $msg -Type Success
        Write-Log "=======================" -Type Success
    }
}

# ----------------------------------------------------------------------------
# Catálogo de ações (fonte de verdade, compartilhada com a GUI). Todas as Funcoes existem neste arquivo.
# Destr = $true marca ações destrutivas. Params (opcional) = parâmetros da ação.
#   Param: @{ Nome; Rotulo; Tipo='text'|'paths'|'files'|'switch'|'choice'|'password'; Default; Opcoes; Exemplo; Pasta=$true; Arquivo=$true }
# Cartao (opcional) = rótulo do cartão de status da GUI que aponta para a ação; a ordem dos cartões é a alfabética do rótulo.
# -SemApps pula a leitura da lista de apps (Params de Install-Applications ficam vazios).
# ----------------------------------------------------------------------------
function Get-SupremoAcoes {
    param([switch]$SemApps)
    # Um checkbox por app para "Instalar aplicativos" (mesma fonte de Install-Applications:
    # Get-ScriptSupremoAppsList). Os marcados viram um único -Apps na montagem do splat.
    $paramsInstalarApps = @()
    if (-not $SemApps) {
        try {
            foreach ($appDisp in (Get-ScriptSupremoAppsList)) {
                # Checkbox começa vazio: só instala o que o usuário marcar (Install-Applications sem -Apps instalaria TUDO).
                $paramsInstalarApps += @{ Nome = "App_$($appDisp.Id)"; Rotulo = "$($appDisp.Name)  ($($appDisp.Id))"; Tipo = 'switch'; Default = $false; AppObj = $appDisp }
            }
        } catch { $paramsInstalarApps = @() }
    }

    $acoes = @(
        # --- Limpeza ---
        [pscustomobject]@{ Cat='Limpeza'; Titulo='Agendar CHKDSK no reinício';          Func='New-ChkDsk';                  Desc='Executa "chkdsk C: /f /r /x". Como o disco do sistema está em uso, o Windows agenda a verificação para a próxima reinicialização e repara erros e setores defeituosos.'; Destr=$false }
        [pscustomobject]@{ Cat='Limpeza'; Titulo='Varredura de limpeza (escolher o que remover)'; Func='Invoke-CleanupReview'; Desc='Lista as pastas de cache e temporários (TEMP do usuário, Windows\Temp, Prefetch, cache do Windows Update e relatórios de erro) com o tamanho de cada uma. Marque o que deseja limpar e confirme: só as pastas marcadas são esvaziadas. Nada é removido antes da confirmação.'; Destr=$true }
        [pscustomobject]@{ Cat='Limpeza'; Titulo='Limpar arquivos e pastas vazias';     Func='Clear-EmptyFilesAndFolders';  Desc='Remove arquivos de 0 byte e pastas vazias (protege .gitkeep e desktop.ini). Suporta simulação.'; Destr=$true; Params=@(
                                            @{ Nome='Path';             Rotulo='Pastas-raiz (vazio = %TEMP% padrão)'; Tipo='paths';  Default=''; Exemplo='Ex.: D:\Outra Pasta;E:\Downloads (separe várias pastas por ;)'; Pasta=$true }
                                            @{ Nome='IncludeEmptyFiles'; Rotulo='Também remover arquivos de 0 byte';    Tipo='switch'; Default=$true }
                                          ) }
        [pscustomobject]@{ Cat='Limpeza'; Titulo='Limpar arquivos temporários';         Func='Clear-TemporaryFiles';        Desc='Apaga tudo dentro de %TEMP% (pasta temporária do usuário) e C:\Windows\Temp.'; Destr=$true }
        [pscustomobject]@{ Cat='Limpeza'; Titulo='Limpar cache do Windows Update';      Func='Clear-WUCache';               Desc='Para o serviço Windows Update (wuauserv), apaga os arquivos baixados em C:\Windows\SoftwareDistribution\Download e reinicia o serviço. Resolve atualizações travadas ou corrompidas.'; Destr=$true }
        [pscustomobject]@{ Cat='Limpeza'; Titulo='Limpar Prefetch';                     Func='Clear-Prefetch';              Desc='Apaga os arquivos em C:\Windows\Prefetch (cache de programas usados com frequência; o Windows recria aos poucos).'; Destr=$true }
        [pscustomobject]@{ Cat='Limpeza'; Titulo='Limpar WinSxS (componentes)';         Func='Clear-WinSxS';                Desc='Executa "DISM /Online /Cleanup-Image /StartComponentCleanup /ResetBase". Reduz a pasta WinSxS de forma permanente. Atenção: com /ResetBase, as atualizações já instaladas deixam de poder ser desinstaladas.'; Destr=$true }
        [pscustomobject]@{ Cat='Limpeza'; Titulo='Limpeza profunda do sistema';         Func='Clear-DeepSystemCleanup';     Desc='Remove logs antigos do CBS e do DISM e os arquivos de despejo de memória (minidumps e Memory.dmp) em C:\Windows.'; Destr=$true }
        [pscustomobject]@{ Cat='Limpeza'; Titulo='Otimizar volumes (desfrag/ReTrim)';   Func='Optimize-Volumes';            Desc='Em cada volume fixo: se for NTFS, roda desfragmentação; se não for NTFS/FAT32/exFAT (normalmente SSD), roda ReTrim. FAT32 e exFAT são pulados. A escolha é pelo sistema de arquivos, não detecta HDD ou SSD de fato.'; Destr=$false }
        [pscustomobject]@{ Cat='Limpeza'; Titulo='Remover arquivos duplicados';         Func='Remove-DuplicateFiles';       Desc='Procura duplicatas com conteúdo idêntico (hash SHA256) em Downloads, Documentos, Área de Trabalho, Imagens, Vídeos e Música (com subpastas). Mantém 1 cópia por grupo. Por padrão MOVE as demais para revisão em C:\ScriptsLogs\Duplicatas_<data>, com backup automático. Marque "Deletar" para apagar de verdade.'; Destr=$true; Params=@(
                                            @{ Nome='Path';    Rotulo='Pastas-raiz (vazio = Downloads, Documentos, Área de Trabalho, Imagens, Vídeos e Música)'; Tipo='paths'; Default=''; Exemplo='Ex.: D:\Fotos;E:\Backup (separe várias pastas por ;)'; Pasta=$true }
                                            @{ Nome='Manter';  Rotulo='Qual cópia manter em cada grupo'; Tipo='choice'; Default='MaisAntigo'; Opcoes=@('Maior','MaisAntigo','MaisNovo') }
                                            @{ Nome='TiposArquivo'; Rotulo='Filtrar por extensão (vazio = todos)'; Tipo='paths'; Default=''; Exemplo='Ex.: *.jpg;*.pdf (separe por ;)' }
                                            @{ Nome='IncluirComuns'; Rotulo='Filtrar só tipos comuns (fotos, vídeos, documentos e zip)'; Tipo='switch'; Default=$false }
                                            @{ Nome='TamanhoMinimoKB'; Rotulo='Ignorar arquivos menores que (KB)'; Tipo='text'; Default='1' }
                                            @{ Nome='Deletar'; Rotulo='Deletar de verdade (em vez de só mover para revisão)'; Tipo='switch'; Default=$false }
                                            @{ Nome='SemBackup'; Rotulo='Desativar o backup automático antes de mover ou deletar'; Tipo='switch'; Default=$false }
                                          ) }
        [pscustomobject]@{ Cat='Limpeza'; Titulo='Remover pasta Windows.old';          Func='Remove-WindowsOld';           Desc='Se existir C:\Windows.old (backup da instalação anterior, criado em atualizações de versão), apaga a pasta inteira. Libera vários GB.'; Destr=$true }
        [pscustomobject]@{ Cat='Limpeza'; Titulo='Rotina completa de limpeza';         Func='Invoke-Cleanup';              Desc='Roda em sequência: limpeza profunda, Prefetch, spooler de impressão, temporários, arquivos e pastas vazias, cache do Windows Update, WinSxS, limpeza de rede (ARP, DNS, temp, spooler, WU, WinSxS, limpeza profunda, Windows.old, CHKDSK, otimização de volumes), remove Windows.old, faz backup do registro, desativa SMBv1 e roda DISM e SFC.'; Cartao='Limpeza'; Destr=$true }
        [pscustomobject]@{ Cat='Limpeza'; Titulo='Verificação DISM';                    Func='Invoke-DISM-Scan';            Desc='DISM /RestoreHealth: repara a imagem de componentes do Windows.'; Destr=$false }
        [pscustomobject]@{ Cat='Limpeza'; Titulo='Verificação SFC';                    Func='Invoke-SFC-Scan';             Desc='sfc /scannow: verifica e repara arquivos de sistema.'; Destr=$false }

        # --- Privacidade ---
        [pscustomobject]@{ Cat='Privacidade'; Titulo='Desativar Cortana e pesquisa online'; Func='Disable-Cortana-AndSearch'; Desc='Pelo registro: desativa a Cortana (AllowCortana=0) e a busca na nuvem e no Bing (AllowCloudSearch=0), além de ajustes de telemetria e relatório de erros.'; Destr=$false }
        [pscustomobject]@{ Cat='Privacidade'; Titulo='Desativar serviços desnecessários'; Func='Disable-UnnecessaryServices'; Desc='Desativa DiagTrack e dmwappushservice (telemetria), WMPNetworkSvc, serviços do Xbox, MapsBroker, Fax, RemoteRegistry, RetailDemo e WerSvc (relatório de erros), entre outros de baixo uso. Não mexe em biometria (WbioSrvc), compartilhamento de internet (SharedAccess), localização (lfsvc), TrkWks nem PrintNotify.'; Destr=$true }
        [pscustomobject]@{ Cat='Privacidade'; Titulo='Desativar Windows Recall';        Func='Disable-WindowsRecall';       Desc='Ajustes de registro que desativam o Windows Recall (gravação de tela do Windows 11 24H2 ou superior), se o recurso estiver presente.'; Destr=$false }
        [pscustomobject]@{ Cat='Privacidade'; Titulo='Endurecimento de privacidade';    Func='Enable-PrivacyHardening';     Desc='Equivale a Privacidade consolidada (Set-PrivacyBaseline): telemetria, ID de publicidade e coleta de entrada, junto com os demais ajustes. Mantida por compatibilidade.'; Destr=$false }
        [pscustomobject]@{ Cat='Privacidade'; Titulo='Forçar remoção do OneDrive';      Func='Remove-OneDrive-AndRestoreFolders'; Desc='Desinstala o OneDrive e restaura Documentos, Imagens, Área de Trabalho e outras pastas para as pastas locais, fora da sincronização.'; Destr=$true }
        [pscustomobject]@{ Cat='Privacidade'; Titulo='Prevenção de bloatware e privacidade'; Func='Grant-PrivacyAndBloatwarePrevention'; Desc='Equivale a Privacidade consolidada (Set-PrivacyBaseline); os itens opcionais continuam seguindo $ScriptConfig.PrivacyTweaks (ex.: Wi-Fi Sense). Mantida por compatibilidade.'; Destr=$false }
        [pscustomobject]@{ Cat='Privacidade'; Titulo='Privacidade consolidada';       Func='Set-PrivacyBaseline';         Desc='Linha de base única de privacidade (une as três funções antigas): telemetria, diagnóstico e feedback, publicidade e sugestões, localização, Cortana e Bing, apps em segundo plano, câmera e microfone, Wi-Fi Sense, SMBv1, prevenção de bloatware, OneDrive e Game Bar. Mantém UAC, SmartScreen, Defender e Windows Update. Chaves do usuário valem só para a conta atual.'; Destr=$false }
        [pscustomobject]@{ Cat='Privacidade'; Titulo='Reforço de segurança (Defender)';  Func='Enable-WindowsHardening';     Desc='Aplica configurações de segurança do Microsoft Defender (ASR, bloqueio na nuvem, PUA e outras).'; Destr=$false }
        [pscustomobject]@{ Cat='Bloatware'; Titulo='Varredura de bloatware (escolher o que remover)'; Func='Invoke-BloatwareReview';     Desc='Lista os apps Appx e os programas instalados (sem componentes do Windows) numa janela com checkbox. Os que costumam ser bloatware de fábrica já vêm marcados. Remove só o que você marcar e salva o relatório em C:\ScriptsLogs.'; Cartao='Bloatware'; Destr=$true }
        [pscustomobject]@{ Cat='Bloatware'; Titulo='Remover bloatware (padrão)';     Func='Remove-SystemBloatware';      Desc='Remove apps pré-instalados que não são do colégio (Bing, News, Weather, Xbox, Solitaire etc.), respeitando a lista de exceções: winget, Terminal, Store, Calculadora, Fotos, Defender e codecs ficam. O Edge não é removido. Pastas do OneDrive só com -ConfirmarOneDrive.'; Destr=$true }
        [pscustomobject]@{ Cat='Bloatware'; Titulo='Rotina completa de bloatware';    Func='Invoke-Bloatware';            Desc='Roda em sequência: prevenção de bloatware e privacidade, remover bloatware (padrão, sem remover o Edge), desativar serviços desnecessários, desativar Recall, forçar remoção do OneDrive e remover pasta Windows.old.'; Destr=$true }
        [pscustomobject]@{ Cat='Desinstalações'; Titulo='Varredura de desinstalações (escolher o que remover)'; Func='Invoke-UninstallReview'; Desc='Lê tudo o que há na máquina: apps da Store, programas que vêm com o notebook (Lenovo, McAfee, Dropbox etc.), programas instalados e programas do usuário atual. Mostra tudo com os checkboxes vazios. Marque o que deseja e confirme: a remoção é silenciosa e só atinge os itens marcados. Componentes do Windows, runtimes, drivers e atualizações não aparecem. O relatório fica em C:\ScriptsLogs.'; Destr=$true }
        [pscustomobject]@{ Cat='Scripts externos'; Titulo='Atualizar o Script Supremo pela URL'; Func='Update-ScriptFromCloud'; Desc='Baixa a versão mais recente do Script Supremo do GitHub (https) e executa em seguida.'; Destr=$true }
        [pscustomobject]@{ Cat='Scripts externos'; Titulo='Chris Titus Toolbox'; Func='Invoke-ChrisTitusToolbox'; Desc='Baixa e executa o toolbox de terceiros christitus.com/win como administrador. Roda código remoto: use com cuidado.'; Destr=$true }
        [pscustomobject]@{ Cat='Scripts externos'; Titulo='Ativador get.activated.win'; Func='Invoke-WindowsActivator'; Desc='Baixa e executa o script de terceiros get.activated.win como administrador. Roda código remoto: use com cuidado.'; Destr=$true }
        [pscustomobject]@{ Cat='Privacidade'; Titulo='Segurança de macros do Office';   Func='Grant-HardenOfficeMacros';     Desc='Desabilita macros perigosos do Office (Word, Excel e PowerPoint).'; Destr=$false }

        # --- Rede ---
        [pscustomobject]@{ Cat='Rede'; Titulo='Adicionar rede Wi-Fi';                  Func='Add-WiFiNetwork';             Desc='Adiciona o perfil de rede Wi-Fi "VemProMundo - Adm". A senha vem de CMS_WIFI_KEY ou de WiFi.local.json. Use o campo abaixo só para informar outra senha. O campo é mascarado e a senha não é gravada.'; Destr=$false; Params=@(
                                            @{ Nome='WifiKey'; Rotulo='Senha do Wi-Fi (opcional: deixe em branco para usar a configurada)'; Tipo='password'; Default=''; Exemplo='Só preencha para substituir a senha já configurada.' }
                                          ) }
        [pscustomobject]@{ Cat='Rede'; Titulo='Configurar DNS Google e Cloudflare';    Func='Set-DnsGoogleCloudflare';     Desc='Define DNS Google e Cloudflare só no adaptador ativo, com gateway, físico e fora de domínio. Guarda o DNS anterior em C:\ScriptsLogs\dns_backup.json. Não altera adaptadores virtuais (Hyper-V, VPN, Bluetooth).'; Destr=$false }
        [pscustomobject]@{ Cat='Rede'; Titulo='Desativar IPv6';                        Func='Disable-IPv6';                Desc='Desativa o IPv6 pelo registro (DisabledComponents = 0xFF em Tcpip6\Parameters) em todos os adaptadores. Precisa reiniciar o computador para valer.'; Destr=$false }
        [pscustomobject]@{ Cat='Rede'; Titulo='Instalar impressoras de rede';          Func='Install-NetworkPrinters';     Desc='Instala os drivers (Epson WF-C5810, Epson L3250 e Samsung M337x/387x/407x) da pasta de drivers compartilhada e cadastra as impressoras da unidade 2 por IP, porta 9100.'; Cartao='Impressoras'; Destr=$false }
        [pscustomobject]@{ Cat='Rede'; Titulo='Limpar cache ARP';                      Func='Clear-ARP';                   Desc='Executa "netsh interface ip delete arpcache". Limpa a tabela ARP (mapeamento IP e MAC) da rede local.'; Destr=$false }
        [pscustomobject]@{ Cat='Rede'; Titulo='Limpar cache DNS';                      Func='Clear-DNS';                   Desc='Executa "ipconfig /flushdns". Limpa o cache local de resolução de nomes.'; Destr=$false }
        [pscustomobject]@{ Cat='Rede'; Titulo='Limpar spooler de impressão';           Func='Clear-PrintSpooler';          Desc='Para o serviço Spooler, apaga os arquivos presos em C:\Windows\System32\spool\PRINTERS e reinicia o serviço. Resolve impressões presas na fila.'; Destr=$false }
        [pscustomobject]@{ Cat='Rede'; Titulo='Mostrar informações de rede';           Func='Show-NetworkInfo';            Desc='Mostra "ipconfig /all" e um resumo de cada adaptador (interface, IPv4, gateway e servidor DNS) via Get-NetIPConfiguration.'; Destr=$false }
        [pscustomobject]@{ Cat='Rede'; Titulo='Otimizar desempenho de rede';          Func='Optimize-NetworkPerformance'; Desc='Ajustes seguros por registro e netsh: RSS (multi-core), descoberta de MTU, TTL e sem limitação de banda. Não desativa mais o auto-ajuste nem o provedor de congestionamento.'; Destr=$false }
        [pscustomobject]@{ Cat='Rede'; Titulo='Preparar acesso remoto e TrustedHosts'; Func='Initialize-AcessoRemoto'; Desc='Equivale ao PWS.cmd: define a política de execução do usuário como RemoteSigned, coloca as redes como Privadas, liga o WinRM e libera o firewall, instala/atualiza o PowerShell 7 e, se você informar, inclui hosts ou faixas no TrustedHosts (preserva o que já estava). Não cria conta nem senha de administrador. Exige Administrador.'; Destr=$false; Params=@(
                                            @{ Nome='TrustedHosts'; Rotulo='Hosts ou faixas para o TrustedHosts (opcional)'; Tipo='text'; Default=''; Exemplo='Separe por vírgula. Ex.: NOTE-01,192.168.1.* (vazio = não altera; * sozinho é recusado)' }
                                            @{ Nome='FaixaLocal'; Rotulo='Incluir também a faixa /24 da rede atual deste notebook (ex.: 192.168.1.*)'; Tipo='switch'; Default=$false }
                                            @{ Nome='SemPowerShell7'; Rotulo='Pular a instalação/atualização do PowerShell 7'; Tipo='switch'; Default=$false }
                                          ) }
        [pscustomobject]@{ Cat='Rede'; Titulo='Resetar Google Drive Desktop';          Func='Reset-GoogleDriveDesktop';    Desc='Encerra o Google Drive para computador, apaga cache, configurações e contas conectadas localmente (AppData e a chave HKCU\Software\Google\DriveFS) e reabre o app para novo login. NÃO apaga nada da nuvem, mas alterações locais ainda não sincronizadas podem ser perdidas.'; Destr=$true }
        [pscustomobject]@{ Cat='Rede'; Titulo='Rotina completa de rede';               Func='Invoke-NetworkUtilities';     Desc='Roda em sequência: adiciona o Wi-Fi "VemProMundo - Adm", limpa ARP e DNS, limpa o spooler, desativa IPv6, instala as impressoras de rede, aplica as otimizações de rede, configura DNS Google e Cloudflare, mostra as informações de rede e testa a velocidade da internet.'; Cartao='Rede'; Destr=$false }
        [pscustomobject]@{ Cat='Rede'; Titulo='Testar velocidade da internet';         Func='Test-InternetSpeed';          Desc='Instala o Speedtest CLI da Ookla (Ookla.Speedtest.CLI) pelo winget, se ainda não estiver instalado, e roda o teste de download, upload e ping, com tempo limite de 3 minutos e log.'; Destr=$false }

        # --- Sistema ---
        [pscustomobject]@{ Cat='Sistema'; Titulo='Criar contas Suporte e Colégio';    Func='Invoke-ContasEscola';         Desc='Cria a conta Suporte (administradora, para manutenção) e a conta Colégio (padrão, para uso diário), se ainda não existirem. As senhas são digitadas em janelas mascaradas e nunca são gravadas. A conta Colégio só sai dos administradores com a sessão Suporte ativa.'; Cartao='Contas'; Destr=$true; Params=@(
                                            @{ Nome='SenhaSuporte'; Rotulo='Senha da conta Suporte (campo mascarado, nunca gravada)'; Tipo='password'; Default=''; Exemplo='Em branco: a conta Suporte não é criada.' }
                                            @{ Nome='SenhaColegio'; Rotulo='Senha da conta Colégio (campo mascarado, nunca gravada)'; Tipo='password'; Default=''; Exemplo='Em branco: a conta Colégio não é criada.' }
                                          ) }
        [pscustomobject]@{ Cat='Sistema'; Titulo='Criar ponto de restauração';        Func='New-SystemRestorePoint';      Desc='Habilita a Proteção do Sistema e cria um ponto de restauração.'; Destr=$false }
        [pscustomobject]@{ Cat='Sistema'; Titulo='Efeitos visuais para desempenho';   Func='Set-VisualPerformance';       Desc='Pelo registro: VisualFXSetting=2 ("Ajustar para obter um melhor desempenho") e ajusta o UserPreferencesMask. Desliga animações, sombras e transparências. Pode ser preciso reiniciar o Explorer.'; Destr=$false }
        [pscustomobject]@{ Cat='Sistema'; Titulo='Otimizações gerais do sistema';     Func='Grant-SystemOptimizations';   Desc='Ativa a otimização de inicialização (BootOptimizeFunction) e outros ajustes gerais de registro.'; Destr=$false }
        [pscustomobject]@{ Cat='Sistema'; Titulo='Otimizar desempenho do Explorer';   Func='Optimize-ExplorerPerformance'; Desc='Pelo registro: desativa animações de seleção e sombra dos ícones e da barra de tarefas, e desliga os painéis de detalhes e visualização do Explorer.'; Destr=$false }
        [pscustomobject]@{ Cat='Sistema'; Titulo='Plano de energia otimizado';        Func='Set-OptimizedPowerPlan';      Desc='Ativa o plano de energia "Alto desempenho" (powercfg). Se o plano estiver oculto no sistema, cria uma cópia a partir do GUID embutido (powercfg /duplicatescheme) e ativa. Mantém a inicialização rápida LIGADA. Não altera tempos de tela.'; Destr=$false }
        [pscustomobject]@{ Cat='Sistema'; Titulo='Renomear notebook';                 Func='Rename-Notebook';             Desc='Renomeia o computador. Requer reinício para aplicar.'; Destr=$false; Params=@(
                                            @{ Nome='NovoNome'; Rotulo='Novo nome do notebook'; Tipo='text'; Default=''; Exemplo='Ex.: CMS-NOTE-14 (sem espaços nem acentos, máximo de ~15 caracteres)' }
                                          ) }

        # --- Personalização ---
        [pscustomobject]@{ Cat='Personalização'; Titulo='Ajustes de UI (widgets e barra)'; Func='Grant-UITweaks';          Desc='Aplica os ajustes de UI configurados em $ScriptConfig.UITweaks (ex.: ocultar o botão de Widgets no Windows 11). Só faz algo para as opções ativadas na configuração do script.'; Destr=$false }
        [pscustomobject]@{ Cat='Personalização'; Titulo='Ativar tema escuro';          Func='Enable-DarkTheme';            Desc='Registro: AppsUseLightTheme=0 e SystemUsesLightTheme=0 (HKCU\...\Themes\Personalize). Ativa o modo escuro nos apps e no shell do Windows.'; Destr=$false }
        [pscustomobject]@{ Cat='Personalização'; Titulo='Finalizar tarefa na barra';   Func='Enable-TaskbarEndTask';       Desc='Registro: TaskbarEndTask=1. Adiciona "Finalizar tarefa" no menu do botão direito da barra de tarefas. Só funciona no Windows 11 build 23430 ou superior (a função verifica e avisa).'; Destr=$false }
        [pscustomobject]@{ Cat='Personalização'; Titulo='Habilitar sudo';              Func='Enable-Sudo';                 Desc='Registro: EnableSudo=1. Ativa o "sudo" nativo do Windows 11 24H2 ou superior. Precisa fechar e abrir o terminal para valer.'; Destr=$false }
        [pscustomobject]@{ Cat='Personalização'; Titulo='Histórico da área de transferência'; Func='Enable-ClipboardHistory'; Desc='Registro: EnableClipboardHistory=1. Ativa o histórico da área de transferência (Win+V).'; Destr=$false }
        [pscustomobject]@{ Cat='Personalização'; Titulo='Menu de contexto clássico';   Func='Enable-ClassicContextMenu';   Desc='Restaura o menu de contexto clássico, com todas as opções de uma vez, no lugar do menu reduzido do Windows 11.'; Destr=$false }
        [pscustomobject]@{ Cat='Personalização'; Titulo='Restaurar apps após reinício'; Func='Enable-RestartAppsAfterReboot'; Desc='Registro: RestartApps=1 (HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon). Reabre os programas que estavam abertos antes do reinício.'; Destr=$false }
        [pscustomobject]@{ Cat='Personalização'; Titulo='Segundos no relógio';         Func='Enable-TaskbarSeconds';       Desc='Registro: ShowSecondsInSystemClock=1. Mostra os segundos no relógio da barra de tarefas.'; Destr=$false }
        [pscustomobject]@{ Cat='Personalização'; Titulo='Atualizações de outros produtos Microsoft'; Func='Enable-OtherMicrosoftUpdates'; Desc='Registro: EnableFeaturedSoftware=1. Faz o Windows Update atualizar também outros produtos Microsoft instalados.'; Destr=$false }
        [pscustomobject]@{ Cat='Personalização'; Titulo='Windows Update antecipado';   Func='Enable-WindowsUpdateFast';    Desc='Registro: IsContinuousInnovationOptedIn=1. Recebe atualizações assim que disponíveis, antes do lançamento padrão.'; Destr=$false }

        # --- Diagnósticos ---
        [pscustomobject]@{ Cat='Diagnósticos'; Titulo='Diagnósticos avançados';        Func='Invoke-All-DiagnosticsAdvanced'; Desc='Roda em sequência: informações do sistema, uso de disco, informações de rede, SFC, DISM, saúde dos discos (SMART) e agenda o teste de memória do Windows.'; Destr=$false }
        [pscustomobject]@{ Cat='Diagnósticos'; Titulo='Informações do sistema';        Func='Show-SystemInfo';             Desc='Executa "systeminfo" e mostra no log: versão do Windows, memória, hotfixes e outros dados.'; Destr=$false }
        [pscustomobject]@{ Cat='Diagnósticos'; Titulo='Testar memória';                Func='Test-Memory';                 Desc='Abre a Ferramenta de Diagnóstico de Memória do Windows (mdsched.exe). É preciso escolher reiniciar o computador para o teste rodar.'; Destr=$false }
        [pscustomobject]@{ Cat='Diagnósticos'; Titulo='Uso de disco';                  Func='Show-DiskUsage';              Desc='Mostra uma tabela com letra, rótulo, tamanho total e espaço livre (em GB) de cada volume.'; Destr=$false }

        # --- Restauração ---
        [pscustomobject]@{ Cat='Restauração'; Titulo='Backup do registro';             Func='Backup-Registry';             Desc='Exporta HKLM\SOFTWARE, HKLM\SYSTEM e HKCU para 3 arquivos .reg em uma pasta nova em Documentos (reg_backup_<data_hora>).'; Destr=$false }
        [pscustomobject]@{ Cat='Restauração'; Titulo='Desfazer reforço de privacidade'; Func='Undo-PrivacyHardening';     Desc='Desfaz os ajustes aplicados por "Endurecimento de privacidade" (Enable-PrivacyHardening).'; Destr=$false }
        [pscustomobject]@{ Cat='Restauração'; Titulo='Desfazer tudo (rotina)';         Func='Invoke-Undo';                 Desc='Roda em sequência: reativa as notificações da Central de Ações, restaura os tweaks do Painel de Controle, restaura IPv6 e UAC padrão, restaura macros do Office, reinstala o OneDrive, restaura o registro (backup mais recente) e restaura os efeitos visuais padrão.'; Destr=$true }
        [pscustomobject]@{ Cat='Restauração'; Titulo='Reinstalar OneDrive';            Func='Restore-OneDrive';            Desc='Executa C:\Windows\SysWOW64\OneDriveSetup.exe (instalador do próprio Windows). Se o arquivo não existir, avisa o erro e não faz nada.'; Destr=$false }
        [pscustomobject]@{ Cat='Restauração'; Titulo='Restaurar registro';             Func='Restore-Registry';            Desc='Restaura o registro (HKLM\SOFTWARE, HKLM\SYSTEM e HKCU) a partir de uma pasta de backup gerada por "Backup do registro".'; Destr=$true; Params=@(
                                            @{ Nome='BkpPath'; Rotulo='Pasta do backup do registro'; Tipo='text'; Default=''; Exemplo='Ex.: C:\Users\SeuUsuario\Documents\reg_backup_20260814_140000'; Pasta=$true }
                                          ) }
        [pscustomobject]@{ Cat='Restauração'; Titulo='Restaurar todos os padrões';     Func='Restore-SystemDefaults';      Desc='Grava de volta os valores padrão de fábrica do Windows no registro (Explorer, efeitos visuais, privacidade e outros). Desfaz de uma vez os tweaks de Painel de Controle, Privacidade, Extras e o endurecimento de privacidade.'; Destr=$true }

        # --- Instalação ---
        [pscustomobject]@{ Cat='Instalação'; Titulo='Atualizar PowerShell';           Func='Update-PowerShell';           Desc='Instala ou atualiza o PowerShell (aka.ms/install-powershell).'; Destr=$false }
        [pscustomobject]@{ Cat='Instalação'; Titulo='Atualizações do Windows (escolher o modo)'; Func='Grant-WindowsUpdates'; Desc='Usa o módulo PSWindowsUpdate. Listar só mostra o que está pendente. Críticas instala só as de segurança e as críticas. Todas instala tudo. O computador só reinicia sozinho se a opção de reinício automático for marcada.'; Destr=$true; Params=@(
                                            @{ Nome='Modo'; Rotulo='Modo de atualização'; Tipo='choice'; Default='Listar'; Opcoes=@('Criticas','Listar','Todas') }
                                            @{ Nome='AutoReboot'; Rotulo='Reiniciar automaticamente se for preciso'; Tipo='switch'; Default=$false }
                                          ) }
        [pscustomobject]@{ Cat='Instalação'; Titulo='Atualizar Windows e drivers';     Func='Update-WindowsAndDrivers';    Desc='Instala o módulo PSWindowsUpdate (se faltar) e roda Get-WindowsUpdate com instalação automática, sem reiniciar sozinho. Depois roda "winget upgrade --all", que atualiza TODOS os programas instalados pelo winget, não só drivers.'; Destr=$false }
        [pscustomobject]@{ Cat='Instalação'; Titulo='Instalar aplicativos';           Func='Install-Applications';        Desc='Escolha os aplicativos abaixo (winget; usa Apps.json se existir) e clique em Executar. Janela de checkbox com "Marcar todos" e "Desmarcar todos".'; Cartao='Apps'; Destr=$false; Params=$paramsInstalarApps }
        [pscustomobject]@{ Cat='Instalação'; Titulo='Instalar apps portáteis';        Func='Install-PortableApps';        Desc='Copia para C:\Portateis os apps portáteis da pasta compartilhada da Tecnologia (cada pasta com um .exe) que você marcar na janela de checkbox, e cria atalho no menu Iniciar.'; Cartao='Portáteis'; Destr=$false }
        [pscustomobject]@{ Cat='Instalação'; Titulo='Instalar Lightshot';             Func='Install-Lightshot';           Desc='Instala (ou atualiza para) a versão mais recente do Lightshot pelo winget (Skillbrains.Lightshot).'; Destr=$false }
        [pscustomobject]@{ Cat='Instalação'; Titulo='Instalar perfil PowerShell (produtividade)'; Func='Install-PowerShellProfile'; Desc='Instala uma cópia "limpa" do perfil pessoal neste notebook: funções de log, limpeza e rede, aliases, e PSReadLine, oh-my-posh, Terminal-Icons, zoxide e PSFzf (cada um só ativa se já estiver instalado). Faz backup do perfil existente antes de sobrescrever. Precisa abrir um terminal novo depois.'; Destr=$true; Params=@(
                                            @{ Nome='Modo'; Rotulo='Modo do perfil'; Tipo='choice'; Default='Basico'; Opcoes=@('Aprimorado','Basico'); Exemplo='Básico: funções e aliases. Aprimorado: acrescenta PSReadLine, oh-my-posh, Terminal-Icons, zoxide e PSFzf.' }
                                            @{ Nome='SemBackup'; Rotulo='Desativar o backup automático do perfil existente antes de sobrescrever'; Tipo='switch'; Default=$false }
                                          ) }
        [pscustomobject]@{ Cat='Instalação'; Titulo='Reparar Ferramenta de Captura e instalar Lightshot'; Func='Invoke-ScreenshotToolFix'; Desc='Corrige a Ferramenta de Captura nativa (reativa o Print Screen, reregistra o pacote Microsoft.ScreenSketch e confirma a instalação pelo winget ou pela Microsoft Store) e em seguida instala a versão mais recente do Lightshot. Uso típico: o print nativo parou de funcionar.'; Destr=$false }

        # --- Avançado ---
        [pscustomobject]@{ Cat='Avançado'; Titulo='Configurações de GPO e registro';   Func='Grant-GPORegistrySettings';   Desc='Aplica configurações de GPO pelo registro (Edge, Chrome, busca de drivers e outras).'; Destr=$false }
        [pscustomobject]@{ Cat='Avançado'; Titulo='Desativar UAC';                    Func='Disable-UAC';                 Desc='Desativa o Controle de Conta de Usuário (UAC).'; Destr=$false }
        [pscustomobject]@{ Cat='Avançado'; Titulo='Tweaks de Painel de Controle';     Func='Grant-ControlPanelTweaks';    Desc='Registro: mostra extensões de arquivo e arquivos ocultos do sistema, desativa "sacudir para minimizar", itens recentes e frequentes e a animação de minimizar. Garante o acesso ao Painel de Controle, ao menu de contexto, à Área de Trabalho e ao Localizar.'; Destr=$false }
        [pscustomobject]@{ Cat='Avançado'; Titulo='Tweaks de privacidade';            Func='Grant-PrivacyTweaks';         Desc='Equivale a Privacidade consolidada (Set-PrivacyBaseline): dezenas de chaves de registro de privacidade. Mantém o UAC ativado. Mantida por compatibilidade.'; Destr=$false }
        [pscustomobject]@{ Cat='Avançado'; Titulo='Tweaks extras';                    Func='Grant-ExtraTweaks';           Desc='Registro: desativa telemetria do Edge e do Office, SysMain, SmartScreen, Game DVR, hibernação rápida, reinício automático após tela azul, serviços de Fax, RAS e discagem, indexação (WSearch) e Relatório de Erros. ATENÇÃO: também APAGA a chave StartupApproved\Run (reseta os itens de inicialização gerenciados).'; Destr=$false }

        # --- Rotinas ---
        [pscustomobject]@{ Cat='Rotinas'; Titulo='Manutenção completa';               Func='Show-FullMaintenance';        Desc='Roda em sequência: aplicativos padrão, impressoras de rede e otimização de rede, desativa SMBv1 e reforça macros do Office, remove bloatware, OneDrive, rotina completa de limpeza, tweaks de privacidade, painel de controle e extras, desativa Cortana e termina com SFC e DISM. Não agenda CHKDSK (exige reinício).'; Destr=$true }
        [pscustomobject]@{ Cat='Rotinas'; Titulo='Rotina Colégio (completa)';         Func='Invoke-Colegio';              Desc='Pré-checagem (administrador, espaço, bateria, internet, reinício pendente) e depois as etapas, nesta ordem: ponto de restauração e backup do registro, atualizações críticas, remoções (OneDrive, bloatware, Recall), privacidade e segurança, ajustes de desempenho e, por último, a limpeza. Desatendida por padrão; Wi-Fi, apps e personalização são opcionais. Termina com a tabela de resultado por etapa e o caminho do log. Nunca reinicia sozinha. Fora da rotina: DNS Google/Cloudflare, tweaks extras e macros do Office.'; Cartao='Completa'; Destr=$true; Params=@(
                                            @{ Nome='Wifi'; Rotulo='Cadastrar o Wi-Fi VemProMundo - Adm (abre janela de senha)'; Tipo='switch'; Default=$false }
                                            @{ Nome='Apps'; Rotulo='Instalar aplicativos no fim (abre o seletor de apps)'; Tipo='switch'; Default=$false }
                                            @{ Nome='Personalizacao'; Rotulo='Incluir personalização (menu clássico, tema escuro, sudo, relógio com segundos)'; Tipo='switch'; Default=$false }
                                            @{ Nome='IgnorarPreChecagem'; Rotulo='Ignorar a pré-checagem (não recomendado)'; Tipo='switch'; Default=$false }
                                          ) }
        [pscustomobject]@{ Cat='Rotinas'; Titulo='Rotina Colégio: ver as etapas';     Func='Show-ColegioEtapas';          Desc='Mostra, sem executar nada, as etapas que a Rotina Colégio rodaria, na ordem. É a mesma lista que a rotina usa.'; Destr=$false; Params=@(
                                            @{ Nome='Wifi'; Rotulo='Incluir o Wi-Fi'; Tipo='switch'; Default=$false }
                                            @{ Nome='Apps'; Rotulo='Incluir a instalação de aplicativos'; Tipo='switch'; Default=$false }
                                            @{ Nome='Personalizacao'; Rotulo='Incluir personalização'; Tipo='switch'; Default=$false }
                                          ) }

        # --- Ferramentas ---
        [pscustomobject]@{ Cat='Ferramentas'; Titulo='Converter vídeos iVMS-4200 (HEVC para MP4)'; Func='Convert-IvmsCctvVideos'; Desc='Converte vídeos exportados do iVMS-4200 (H.265, com proporção errada) para MP4 compatível, via ffmpeg: remuxa o vídeo sem recodificar, corrige a proporção, recodifica o áudio para AAC e ativa o faststart. Salva com o mesmo nome do arquivo de origem e não sobrescreve por padrão. Requer ffmpeg no PATH.'; Destr=$false; Params=@(
                                            @{ Nome='SourceFiles'; Rotulo='Vídeo(s) de origem (.mp4 do iVMS-4200)'; Tipo='files'; Default=''; Exemplo='Clique no botão para escolher um ou mais arquivos (pode clicar de novo para somar).'; Arquivo=$true }
                                            @{ Nome='DestFolder'; Rotulo='Pasta de destino'; Tipo='text'; Default=''; Exemplo='Ex.: C:\Videos\Convertidos'; Pasta=$true }
                                            @{ Nome='SobrescreverExistente'; Rotulo='Sobrescrever se já existir arquivo com o mesmo nome no destino'; Tipo='switch'; Default=$false }
                                          ) }
        [pscustomobject]@{ Cat='Ferramentas'; Titulo='Comprimir vídeos (WhatsApp e e-mail)'; Func='Compress-Videos'; Desc='Reduz o tamanho de vídeos (MP4, MKV, AVI, MOV...) via ffmpeg, salvando como "nome_comprimido.mp4"; o ORIGINAL nunca é alterado nem apagado. Perfil Leve (qualidade alta, até 1080p), Médio (equilíbrio, até 720p) ou Forte (bem menor, até 480p). Se preencher "Tamanho máximo (MB)", o script calcula o bitrate pela duração para ficar nesse tamanho e o perfil é ignorado. Se o resultado não ficar menor que o original, é descartado. Requer ffmpeg no PATH (winget install Gyan.FFmpeg).'; Destr=$false; Params=@(
                                            @{ Nome='SourceFiles'; Rotulo='Vídeo(s) de origem'; Tipo='files'; Default=''; Exemplo='Clique no botão para escolher um ou mais arquivos (pode clicar de novo para somar).'; Arquivo=$true }
                                            @{ Nome='DestFolder'; Rotulo='Pasta de destino (vazio = mesma pasta do vídeo)'; Tipo='text'; Default=''; Exemplo='Ex.: C:\Videos\Menores'; Pasta=$true }
                                            @{ Nome='Perfil'; Rotulo='Perfil de compressão'; Tipo='choice'; Default='Medio'; Opcoes=@('Leve','Medio','Forte') }
                                            @{ Nome='TamanhoAlvoMB'; Rotulo='Tamanho máximo por vídeo, em MB (opcional; vazio = usa o perfil)'; Tipo='text'; Default=''; Exemplo='Ex.: 15 (o script calcula pela duração; fica próximo, com margem de 8%)' }
                                            @{ Nome='SobrescreverExistente'; Rotulo='Sobrescrever se já existir o arquivo "_comprimido" no destino'; Tipo='switch'; Default=$false }
                                          ) }
        [pscustomobject]@{ Cat='Ferramentas'; Titulo='Organizar fotos e vídeos (CamFix)'; Func='Invoke-CamFix'; Desc='Porta do script pessoal CamFix. rename: renomeia fotos e vídeos pela data EXIF (requer exiftool no PATH). clean: remove espaços duplicados no nome. emptyfolders: remove pastas vazias (sempre recursivo). dedupe-suffix: MOVE (não apaga) arquivos "nome 2.ext" que já têm um "nome.ext" para a subpasta _DUPLICADOS_PADRAO, para revisão.'; Destr=$true; Params=@(
                                            @{ Nome='Command'; Rotulo='O que fazer'; Tipo='choice'; Default='rename'; Opcoes=@('clean','dedupe-suffix','emptyfolders','rename') }
                                            @{ Nome='Path'; Rotulo='Pasta-raiz'; Tipo='text'; Default=''; Exemplo='Ex.: D:\Fotos\Viagem'; Pasta=$true }
                                            @{ Nome='Recurse'; Rotulo='Incluir subpastas (emptyfolders já é sempre recursivo)'; Tipo='switch'; Default=$false }
                                            @{ Nome='IncludeVideos'; Rotulo='(só rename) Também renomear vídeos pela data EXIF'; Tipo='switch'; Default=$false }
                                            @{ Nome='AllFiles'; Rotulo='(só rename) Renomear qualquer arquivo, não só fotos e vídeos conhecidos'; Tipo='switch'; Default=$false }
                                          ) }
    )

    # Normaliza: toda ação tem Params e Cartao (vazios quando não se aplicam).
    foreach ($acao in $acoes) {
        if ($acao.PSObject.Properties.Name -notcontains 'Params') { Add-Member -InputObject $acao -NotePropertyName Params -NotePropertyValue @() }
        if ($acao.PSObject.Properties.Name -notcontains 'Cartao') { Add-Member -InputObject $acao -NotePropertyName Cartao -NotePropertyValue $null }
    }
    return $acoes
}

# Abre a interface grafica (WPF). Carrega Gui.ps1 do lado do script; se nao existir
# (execucao via 'irm | iex', sem arquivo local), baixa do repositorio para o TEMP.
function Show-Gui {
    try {
        $guiPath = $null
        if ($PSScriptRoot) {
            $cand = Join-Path $PSScriptRoot 'Gui.ps1'
            if (Test-Path $cand) { $guiPath = $cand }
        }
        if (-not $guiPath) {
            Write-Log "Gui.ps1 nao encontrado localmente — baixando do repositorio..." -Type Info
            $guiPath = Join-Path $env:TEMP 'CMS_Gui.ps1'
            Invoke-RestMethod 'https://raw.githubusercontent.com/RegnonMolina/Colegio/main/Gui.ps1' -OutFile $guiPath
        }
        . $guiPath
        Show-MaintenanceGui -GuiPath $guiPath
    } catch {
        Write-Log "Erro ao abrir a interface grafica: $($_.Exception.Message)" -Type Error
    }
}

# -------------------------------------------------------------------------
# Ativa o script (CHAMADA PRINCIPAL NO FINAL)
Start-ScriptSupremo
