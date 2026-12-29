# Check-Config.ps1 Read-ReadmeFile: a README saved in the Windows code page (1252) is read as 1252, not as UTF-8 with
# replacement characters; a UTF-8 README stays as it is.   pwsh -NoProfile -File windows/tests/Test-CheckConfigEncoding.ps1
$ErrorActionPreference = 'Stop'; $fail = 0
$src = Join-Path $PSScriptRoot '..\Check-Config.ps1'
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $src).ProviderPath, [ref]$null, [ref]$null)
$fn = @($ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq 'Read-ReadmeFile' }, $true))
if ($fn.Count -ne 1) { 'FAILED: Check-Config.ps1 has no Read-ReadmeFile'; exit 1 }
. ([scriptblock]::Create($fn[0].Extent.Text))
$dir = Join-Path ([IO.Path]::GetTempPath()) "cc-enc-$PID"; New-Item -ItemType Directory -Force $dir | Out-Null
$dash = [string][char]0x2014; $q = [string][char]0x2019
$line = "ExampleCo Office Server $dash README. Alice$($q)s files must stay."
try {
    $cp = [Text.Encoding]::GetEncoding(1252)
    [IO.File]::WriteAllBytes("$dir\a.txt", $cp.GetBytes($line))
    [IO.File]::WriteAllText("$dir\b.html", "<html><body><p>$line</p></body></html>", [Text.UTF8Encoding]::new($false))
    $a = Read-ReadmeFile "$dir\a.txt"; $b = (Read-ReadmeFile "$dir\b.html").Trim()
    if ($a.Contains([char]0xFFFD)) { $fail++; "FAIL code-page README: replacement characters left: $a" }
    if ($a -ne $line) { $fail++; "FAIL code-page README: got '$a'" }
    if ($b -ne $line) { $fail++; "FAIL UTF-8 README changed: got '$b'" }
} finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
if ($fail) { "FAILED: $fail"; exit 1 }
'PASSED: Check-Config.ps1 reads a code-page README as 1252 and a UTF-8 one as UTF-8'
