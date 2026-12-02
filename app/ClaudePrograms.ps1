function Get-ClaudePrograms {
    $family = 'Claude_pzs8sxrjxfjjc'
    $pkg = Get-AppxPackage -Name Claude | Where-Object PackageFamilyName -eq $family | Select-Object -First 1
    $desktop = if ($pkg) { Join-Path $pkg.InstallLocation 'app\Claude.exe' }
    if (!$desktop -or !(Test-Path -LiteralPath $desktop)) {
        $desktop = @("$env:LOCALAPPDATA\AnthropicClaude\app-*\Claude.exe","$env:LOCALAPPDATA\Programs\Claude\Claude.exe") |
            ForEach-Object { Get-Item -Path $_ -ErrorAction SilentlyContinue } |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
    }
    if (!$desktop) { throw 'Claude Desktop package missing.' }
    $roots = @("$env:LOCALAPPDATA\Claude-Data\$family\claude-code",
        "$env:APPDATA\npm\node_modules\@anthropic-ai\claude-code",
        "$env:USERPROFILE\.local\share\claude\versions")
    $paths = @($desktop)
    foreach ($r in $roots) {
        if (Test-Path -LiteralPath $r) {
            $paths += @(Get-ChildItem -LiteralPath $r -Filter '*.exe' -Recurse -File |
                Where-Object { $_.Name -in 'claude.exe','claude-code.exe' -or
                    ($r -like '*\versions' -and $_.BaseName -match '^\d+\.\d+\.\d+') } | Select-Object -ExpandProperty FullName)
        }
    }
    $paths += @(Get-Item -Path "$env:USERPROFILE\.local\bin\claude.exe","$env:USERPROFILE\.vscode\extensions\anthropic.claude-code-*\resources\native-binary\claude.exe" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)
    $paths += @(Get-Command -Name claude.exe,claude-code.exe -All -CommandType Application -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
    $session=(Get-Process -Id $PID).SessionId
    $paths += @(Get-Process -Name claude,claude-code -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session -and $_.Path } | Select-Object -ExpandProperty Path)
    $paths = @($paths | Sort-Object -Unique)
    if ($paths.Count -lt 2) { throw 'Native Claude Code engine missing. Shared node.exe is not enrolled.' }
    [pscustomobject]@{ Desktop=$desktop; Paths=$paths }
}
