# Unit Tests: Single-File Bundler, UTF-8 BOM + CRLF, Strict PS 4.0/5.1 AST Compatibility, End-to-End Execution

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$bundler = Join-Path $repoRoot 'build/Build-Bundle.ps1'
$bundlePath = Join-Path $repoRoot 'dist/Invoke-WUTroubleshooter.ps1'

# 1. Run build script
& $bundler -OutputFile $bundlePath
Assert-True (Test-Path -LiteralPath $bundlePath -PathType Leaf) 'dist/Invoke-WUTroubleshooter.ps1 was created'

# 2. Verify UTF-8 BOM (EF BB BF) and CRLF line endings
$bytes = [System.IO.File]::ReadAllBytes($bundlePath)
Assert-True ($bytes.Length -gt 20000) "Bundle size is substantial ($($bytes.Length) bytes)"
Assert-Equal $bytes[0] 0xEF 'Bundle starts with UTF-8 BOM byte 0xEF'
Assert-Equal $bytes[1] 0xBB 'Bundle starts with UTF-8 BOM byte 0xBB'
Assert-Equal $bytes[2] 0xBF 'Bundle starts with UTF-8 BOM byte 0xBF'

$text = [System.Text.Encoding]::UTF8.GetString($bytes)
Assert-Contains $text "`r`n" 'Bundle uses CRLF line endings'
Assert-True ($text -notmatch "[^\r]\n") 'Bundle has no bare LF line endings'

# 3. Parse AST of bundled script -> zero syntax errors
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($bundlePath, [ref]$tokens, [ref]$parseErrors)
Assert-Equal $parseErrors.Count 0 "Bundle parses with zero AST errors (actual: $($parseErrors.Count))"

# 4. Strict PS 4.0 / 5.1 Compatibility AST Rules across ALL src/*.ps1 AND dist/Invoke-WUTroubleshooter.ps1
$allFiles = @(Get-ChildItem -LiteralPath (Join-Path $repoRoot 'src') -Recurse -Filter '*.ps1' | ForEach-Object { $_.FullName })
$allFiles += $bundlePath

foreach ($f in $allFiles) {
    $t = $null
    $e = $null
    $fAst = [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$t, [ref]$e)
    $fname = Split-Path -Leaf $f
    Assert-Equal $e.Count 0 "$fname parses cleanly"

    # Forbid PowerShell 5+ class / enum (TypeDefinitionAst)
    $typeDefs = $fAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.TypeDefinitionAst] }, $true)
    Assert-Equal $typeDefs.Count 0 "$fname has zero class/enum definitions (PS 4.0 safe)"

    # Forbid PS 7-only operators: ??, ??=, &&, ||, TernaryExpressionAst
    $badTokens = @($t | Where-Object { $_.Kind -in @('QuestionQuestion', 'QuestionQuestionEquals', 'AndAnd', 'PipelineChain') })
    Assert-Equal $badTokens.Count 0 "$fname has zero PS 7-only operators (??, &&, ||)"
    $ternaries = $fAst.FindAll({ param($n) $n.GetType().Name -eq 'TernaryExpressionAst' }, $true)
    Assert-Equal $ternaries.Count 0 "$fname has zero ternary expressions (?:)"

    # Forbid ::new(, Add-Type command invocation, -AsHashtable, -Parallel
    $raw = Get-Content -LiteralPath $f -Raw -Encoding UTF8
    Assert-True ($raw -notmatch '::new\s*\(') "$fname does not use ::new() (PS 4.0 safe)"
    $addTypeCmds = $fAst.FindAll({
        param($n)
        ($n -is [System.Management.Automation.Language.CommandAst]) -and ($n.GetCommandName() -eq 'Add-Type')
    }, $true)
    Assert-Equal $addTypeCmds.Count 0 "$fname does not invoke Add-Type"
    Assert-True ($raw -notmatch '-AsHashtable\b') "$fname does not use -AsHashtable (PS 7 only)"
    Assert-True ($raw -notmatch 'ForEach-Object\s+-Parallel\b') "$fname does not use ForEach-Object -Parallel"
}

# 5. Execute the ACTUAL bundled single-file script end-to-end with -ConsoleOnly -SkipExit
$bundleTmpOut = Join-Path ([System.IO.Path]::GetTempPath()) ('wut-bundle-run-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
try {
    $resCtx = & $bundlePath -NoMenu -ConsoleOnly -Quiet -SkipExit -OutputPath $bundleTmpOut
    Assert-True ($null -ne $resCtx) 'Bundled script executed end-to-end with -NoMenu -Quiet and returned context'
    Assert-Equal $resCtx.ToolVersion '1.2.1' 'Bundled script reports version 1.2.1'
    Assert-True (-not $resCtx.Options.Interactive) 'Bundled script honors -NoMenu switch'
    Assert-True ($resCtx.Checks.Count -ge 10) "Bundled script produced diagnostic checks ($($resCtx.Checks.Count))"
    $seqCtx = & $bundlePath -NoMenu -ConsoleOnly -Quiet -NoParallel -SkipExit -OutputPath $bundleTmpOut
    Assert-True ($seqCtx.Options.NoParallel) 'Bundled script honors -NoParallel switch'
} finally {
    Remove-Item -LiteralPath $bundleTmpOut -Recurse -Force -ErrorAction SilentlyContinue
}
