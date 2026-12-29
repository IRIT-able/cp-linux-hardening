# Check that MozillaPrefs knows the Firefox and Thunderbird prefs past TLS and safe browsing (HSTS preload, blocklist, sandbox,
# certificate pinning, OCSP stapling, data: URLs, unwanted downloads, add-on scopes, breach alerts, the mail scam checks, DNS
# prefetch, external GnuPG): a weak line is found and its fix rewrites that line in place with the safe value, and a safe or
# stricter line is left. Runs off Windows too (one made-up file under TEMP).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasMozillaPrefsMore.ps1
param([string]$Extras = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Extras, [ref]$null, [ref]$null)
foreach ($v in '$MozillaSafePrefs', '$MozPrefLine') {
    $a = $ast.Find({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq $v }, $true)
    if (-not $a) { throw "$v not found" }; . ([scriptblock]::Create($a.Extent.Text))
}
foreach ($n in 'Get-ExtraMozillaPrefs', 'Get-ExtraMozSafeValue') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) }
}
# The fix block of the MozillaPrefs entry, as the run calls it.
$pair = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.HashtableAst] }, $true) | ForEach-Object { $_.KeyValuePairs } | Where-Object { "$($_.Item1)" -eq 'MozillaPrefs' } | Select-Object -First 1
if (-not $pair) { throw 'MozillaPrefs entry not found' }
$fixAst = $pair.Item2.Find({ $args[0] -is [System.Management.Automation.Language.HashtableAst] }, $true).KeyValuePairs | Where-Object { "$($_.Item1)" -eq 'Fix' }
$fix = & ([scriptblock]::Create($fixAst.Item2.Extent.Text))   # the text is { ... }: running it gives the block
function Ok { param($m) }
$cfg = Join-Path ([IO.Path]::GetTempPath()) "cp-mozmore-$PID.cfg"
function Get-ExtraMozillaPrefFiles { Get-Item -LiteralPath $cfg }
$weak = [ordered]@{
    'network.stricttransportsecurity.preloadlist' = @('false', 'true'); 'browser.safebrowsing.blockedURIs.enabled' = @('false', 'true')
    'extensions.blocklist.enabled' = @('false', 'true'); 'security.sandbox.content.level' = @('2', '6'); 'security.cert_pinning.enforcement_level' = @('0', '1')
    'security.ssl.enable_ocsp_stapling' = @('false', 'true'); 'security.data_uri.block_toplevel_data_uri_navigations' = @('false', 'true')
    'browser.safebrowsing.downloads.remote.block_potentially_unwanted' = @('false', 'true'); 'extensions.autoDisableScopes' = @('0', '15')
    'signon.management.page.breach-alerts.enabled' = @('false', 'true'); 'mail.phishing.detection.ipaddresses' = @('false', 'true')
    'mail.phishing.detection.mismatched_hosts' = @('false', 'true'); 'mail.phishing.detection.disallow_form_actions' = @('false', 'true')
    'network.dns.disablePrefetch' = @('false', 'true'); 'mail.openpgp.allow_external_gnupg' = @('true', 'false')
}
$fails = @()
try {
    $lines = @('// first line is skipped') + @($weak.Keys | ForEach-Object { "lockPref(`"$_`", $($weak[$_][0]));" }) + 'pref("extensions.autoDisableScopes", 3); // weak too'
    [IO.File]::WriteAllLines($cfg, $lines)
    $got = @(Get-ExtraMozillaPrefs)
    foreach ($k in $weak.Keys) { if ($k -notin @($got | ForEach-Object Key)) { $fails += "not found: $k = $($weak[$k][0])" } }
    if ($got.Count -ne $weak.Count + 1) { $fails += "expected $($weak.Count + 1) findings, got $($got.Count)" }
    if (-not $fails) {
        & $fix
        $after = [IO.File]::ReadAllLines($cfg)
        if ($after.Count -ne $lines.Count) { $fails += "the fix changed the number of lines ($($lines.Count) -> $($after.Count))" }
        $i = 1; foreach ($k in $weak.Keys) { $want = "lockPref(`"$k`", $($weak[$k][1]));"; if ($after[$i] -ne $want) { $fails += "line $($i + 1): '$($after[$i])', expected '$want'" }; $i++ }
        if ($after[-1] -ne 'pref("extensions.autoDisableScopes", 15); // weak too') { $fails += "last line: '$($after[-1])'" }
        if (@(Get-ExtraMozillaPrefs).Count) { $fails += 'findings left after the fix' }
    }
    [IO.File]::WriteAllLines($cfg, @('// first', 'lockPref("security.sandbox.content.level", 8);', 'lockPref("security.cert_pinning.enforcement_level", 1);', 'lockPref("extensions.autoDisableScopes", 14);', 'defaultPref("network.dns.disablePrefetch", true);', 'lockPref("mail.openpgp.allow_external_gnupg", false);'))
    $left = @(Get-ExtraMozillaPrefs); if ($left.Count) { $fails += "safe lines reported: $($left | ForEach-Object { "$($_.Key)=$($_.Value)" })" }
} finally { Remove-Item -LiteralPath $cfg, "$cfg.cp-backup" -Force -ErrorAction SilentlyContinue }
if ($fails) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }
'MozillaPrefs: the added Firefox and Thunderbird prefs are found when weak and rewritten in place; safe and stricter values are left'
