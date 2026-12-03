# Colegio (Script Supremo)

Repositório PÚBLICO `RegnonMolina/Colegio`, clone oficial em `C:\Dev\Colegio`. Scripts de manutenção das estações do Colégio Mundo do Saber, executados nas máquinas via `irm | iex` a partir da branch `main`.

## Atenção
- Push na `main` já é produção: chega na hora a todas as máquinas. Trabalhar em branch e PR.
- Repositório público: nunca commitar senha, chave, token, IP ou dado interno sensível. Segredos só por referência ao cofre.
- A cópia privada antiga "Script-Supremo" está arquivada e divergente; não é fonte.

## Arquivos
- `MaintenanceColegio.ps1`: script principal (funções de manutenção, Write-Log, menu de texto).
- `Gui.ps1`: interface WPF; lê o log do principal pelas tags do Write-Log (`[ERRO]`, `[CRÍTICO]`, `[AVISO]`, `[SUCESSO]`, `[INFORMAÇÃO]`).
- `Apps.example.json` e `WiFi.local.example.json`: modelos de configuração local.
- `CHANGELOG.md` e `README.md`: histórico e uso.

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
