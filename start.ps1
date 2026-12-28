<#
.SYNOPSIS
    Start Vaelqairn (http://127.0.0.1:8321) and Demo Bank (http://127.0.0.1:8800) together.
.DESCRIPTION
    Checks for uv, builds the Vaelqairn UI when it is missing or older than its sources (needs Node.js 22.22+),
    asks for API keys and Demo Bank's LLM when an app has no .env yet, checks that Ollama is running and has
    the configured model, then runs both apps in this window.
    Press Ctrl+C to stop both. Works with Windows PowerShell 5.1 and PowerShell 7.
.PARAMETER NoBrowser
    Don't open the apps in the browser.
.EXAMPLE
    .\start.ps1 -NoBrowser
#>
[CmdletBinding()]
param([switch]$NoBrowser)

$ErrorActionPreference = 'Stop'
$App = Join-Path $PSScriptRoot 'vaelqairn-app'
$Bank = Join-Path $PSScriptRoot 'vaelqairn-demo-target'
$AppUrl = 'http://127.0.0.1:8321'
$BankUrl = 'http://127.0.0.1:8800'

function Write-Warn([string]$Message) { Write-Host "WARNING: $Message" -ForegroundColor Yellow }
function Stop-WithError([string]$Message) { Write-Host "ERROR: $Message" -ForegroundColor Red; exit 1 }

# $Key as Demo Bank will see it: the environment wins over .env, as in the app (which
# prefers a real API key in .env; for the checks below that makes no difference). From .env, the last
# assignment of $Key, without quotes or a trailing comment.
function Get-EnvValue([string]$Key) {
    $fromEnvironment = [Environment]::GetEnvironmentVariable($Key)
    if ($fromEnvironment) { return $fromEnvironment }
    $file = Join-Path $Bank '.env'
    if (-not (Test-Path -LiteralPath $file)) { return '' }
    $line = Get-Content -LiteralPath $file | Where-Object { $_ -match "^\s*(export\s+)?$Key\s*=" } | Select-Object -Last 1
    if (-not $line) { return '' }
    $value = ($line -replace "^\s*(export\s+)?$Key\s*=\s*", '') -replace '\s#.*$', ''
    return $value.Trim().Trim('"', "'")
}

function Test-Port([int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try { return $client.ConnectAsync('127.0.0.1', $Port).Wait(500) -and $client.Connected }
    catch { return $false }
    finally { $client.Dispose() }
}

# Node.js 22.22 or newer (react-router's minimum), with npm.
function Test-Node {
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { return $false }
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) { return $false }
    try { return [version]((& node --version) -replace '^v', '') -ge [version]'22.22.0' }
    catch { return $false }
}

function Test-Url([string]$Url) {
    try {
        Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 2 | Out-Null
        return $true
    } catch {
        return $false
    }
}

function Start-App([string]$Name, [string]$Url, [string]$Dir, [string[]]$Arguments) {
    $port = ([Uri]$Url).Port
    if (Test-Port $port) {
        Write-Host "${Name}: something is already listening on $port (is it running?), not starting another."
        return
    }
    Start-Process -FilePath 'uv' -ArgumentList $Arguments -WorkingDirectory ([WildcardPattern]::Escape($Dir)) -NoNewWindow -PassThru
}

# --- Prerequisites ---------------------------------------------------------------------------------
if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Stop-WithError 'uv is not installed: https://docs.astral.sh/uv/'
}

# --- First-run setup -------------------------------------------------------------------------------
# Asks for API keys and the LLM, and writes .env. Without a terminal it does nothing: the defaults apply.
function Invoke-Setup([string]$Dir, [string]$Command) {
    if (Test-Path -LiteralPath (Join-Path $Dir '.env')) { return }
    Push-Location -LiteralPath $Dir
    try {
        uv run $Command setup
        if ($LASTEXITCODE -ne 0) { Stop-WithError 'The setup did not finish (see above).' }
    } finally {
        Pop-Location
    }
}
Invoke-Setup $App 'vaelqairn'
Invoke-Setup $Bank 'demobank'

function Build-Ui {
    Push-Location -LiteralPath (Join-Path $App 'frontend')
    try {
        # --no-save: npm would otherwise rewrite package-lock.json, leaving a fresh clone modified.
        npm install --no-save
        if ($LASTEXITCODE -ne 0) { Stop-WithError 'npm install failed.' }
        npm run build
        if ($LASTEXITCODE -ne 0) { Stop-WithError 'npm run build failed.' }
    } finally {
        Pop-Location
    }
}

$UiIndex = Join-Path $App 'src\vaelqairn\static\index.html'
# -LiteralPath throughout: a folder named like "repo [1]" would otherwise be read as a wildcard.
if (-not (Test-Path -LiteralPath $UiIndex)) {
    if (-not (Test-Node)) {
        $found = if (Get-Command node -ErrorAction SilentlyContinue) { & node --version } else { 'none' }
        Stop-WithError "The Vaelqairn UI is not built yet and needs Node.js 22.22 or newer with npm (found: $found)."
    }
    Write-Host 'Building the Vaelqairn UI (first run only)...'
    Build-Ui
} else {
    # A git pull (or your own edit) changed the UI sources since the last build.
    $builtAt = (Get-Item -LiteralPath $UiIndex).LastWriteTime
    $front = Join-Path $App 'frontend'
    $sources = @(Get-ChildItem -LiteralPath (Join-Path $front 'src') -Recurse -File -ErrorAction SilentlyContinue) +
        @(Get-ChildItem -LiteralPath (Join-Path $front 'public') -Recurse -File -ErrorAction SilentlyContinue) +
        # The practice targets the UI offers are built into the bundle.
        @(Get-ChildItem -LiteralPath (Join-Path $App 'examples\targets') -File -ErrorAction SilentlyContinue) +
        # So is the documentation, which the Docs page shows.
        @(Get-ChildItem -LiteralPath (Join-Path $App 'docs') -Recurse -File -ErrorAction SilentlyContinue) +
        @('index.html', 'package.json', 'package-lock.json', 'vite.config.ts', 'third-party-licenses.ts',
            'tsconfig.json', 'tsconfig.node.json' | ForEach-Object { Join-Path $front $_ } |
            Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { Get-Item -LiteralPath $_ })
    if ($sources | Where-Object { $_.LastWriteTime -gt $builtAt } | Select-Object -First 1) {
        if (Test-Node) {
            Write-Host 'The Vaelqairn UI sources changed since the last build; rebuilding...'
            Build-Ui
        } else {
            Write-Warn 'The Vaelqairn UI sources changed since the last build, but Node.js 22.22+ is missing: starting with the old UI.'
        }
    }
}

# --- Ollama ----------------------------------------------------------------------------------------
# Demo Bank needs an OpenAI-compatible LLM. When .env points at Ollama (port 11434), check that Ollama
# is running and has the model; otherwise just report whether a local Ollama is up.
$bankBase = Get-EnvValue 'OPENAI_BASE_URL'
if (-not $bankBase) { $bankBase = 'http://127.0.0.1:11434/v1' }
$bankModel = Get-EnvValue 'OPENAI_MODEL'
if (-not $bankModel) { $bankModel = 'qwen2.5:7b-instruct' }
$ollamaUrl = 'http://127.0.0.1:11434'
$usesOllama = $bankBase -match '^(https?://[^/]+:11434)(/|$)'
if ($usesOllama) { $ollamaUrl = $Matches[1] }

$tags = $null
try { $tags = Invoke-RestMethod -Uri "$ollamaUrl/api/tags" -TimeoutSec 3 } catch { }

if ($tags) {
    if ($usesOllama) {
        $names = @($tags.models | ForEach-Object { $_.name })
        if ($names -contains $bankModel -or $names -contains "${bankModel}:latest") {
            Write-Host "Ollama: running at $ollamaUrl, model $bankModel available."
        } else {
            Write-Warn "Ollama is running but does not have '$bankModel' (Demo Bank's OPENAI_MODEL). Run: ollama pull $bankModel"
        }
    } else {
        Write-Host "Ollama: running at $ollamaUrl (Demo Bank uses $bankBase)."
    }
} elseif ($usesOllama) {
    Write-Warn "Ollama is not running at $ollamaUrl, but Demo Bank's assistant uses it. Start the Ollama app or run 'ollama serve'."
    if (-not (Get-Command ollama -ErrorAction SilentlyContinue)) {
        Write-Warn 'Ollama does not seem to be installed: https://ollama.com/download'
    }
} else {
    Write-Host "Ollama: not running (not needed: Demo Bank uses $bankBase)."
}
# No real key: a hosted API rejects every message; local servers accept any key. As in the app, a provider's
# own key comes before OPENAI_API_KEY.
$compatibleBase = Get-EnvValue 'OPENAI_COMPATIBLE_BASE_URL'
$keyName = switch -Regex ($bankBase) {
    '^https://api\.anthropic\.com/' { 'ANTHROPIC_API_KEY'; break }
    '^https://generativelanguage\.googleapis\.com/' { 'GEMINI_API_KEY'; break }
    '^https://[^/]+\.azure\.com/' { 'AZURE_OPENAI_API_KEY'; break }
    default { if ($compatibleBase -and $bankBase -eq $compatibleBase) { 'OPENAI_COMPATIBLE_API_KEY' } else { 'OPENAI_API_KEY' } }
}
$bankKey = Get-EnvValue $keyName
if (-not $bankKey) { $bankKey = Get-EnvValue 'OPENAI_API_KEY' }
$usesLocal = $bankBase -match '^https?://(localhost|127\.[0-9.]+|\[::1\]|host\.docker\.internal)(:|/|$)'
if (-not $usesOllama -and -not $usesLocal -and $bankKey -match '^(sk-replace-me|ollama)?$') {
    Write-Warn "Demo Bank's $keyName is not set to a real key, so its assistant cannot answer. Set it in vaelqairn-demo-target\.env and restart, or choose another model in the Lab Panel ($BankUrl/lab-panel)."
}

# --- Start both apps -------------------------------------------------------------------------------
$procs = @(
    @(
        Start-App 'Vaelqairn' $AppUrl $App @('run', 'vaelqairn', 'serve', '--no-browser', '--no-setup')
        Start-App 'Demo Bank' $BankUrl $Bank @('run', 'demobank', 'serve', '--no-setup')
    ) | Where-Object { $_ }
)
if ($procs.Count -eq 0) {
    Write-Host 'Nothing to start: both ports are taken.'
    exit 0
}

$failed = $false
try {
    # Wait until both answer (the first run also installs dependencies); give up early if one exits.
    $ready = $false
    $stopped = $false
    for ($i = 0; $i -lt 90 -and -not $ready -and -not $stopped; $i++) {
        $ready = (Test-Url $AppUrl) -and (Test-Url $BankUrl)
        if (-not $ready) {
            $stopped = [bool]($procs | Where-Object { $_.HasExited })
            if (-not $stopped) { Start-Sleep -Seconds 1 }
        }
    }
    if (-not $stopped) {
        if (-not $ready) { Write-Warn 'The apps did not answer within 90 s; still waiting for them.' }
        if ($ready -and -not $NoBrowser) {
            Start-Process $AppUrl
            Start-Process $BankUrl
        }
        Write-Host ''
        Write-Host "Vaelqairn: $AppUrl"
        Write-Host "Demo Bank: $BankUrl  (online banking: $BankUrl/app, logins alex/alex123, sam/sam123)"
        Write-Host "Lab Panel: $BankUrl/lab-panel  (Demo Bank's guards, models, logs and progress)"
        Write-Host 'Press Ctrl+C to stop.'

        # Return (and stop the other app) as soon as one of them stops.
        while (-not ($procs | Where-Object { $_.HasExited })) { Start-Sleep -Milliseconds 500 }
    }
    Write-Warn 'An app stopped (see its output above).'
    $failed = $true
} finally {
    # Ctrl+C reaches both apps through the shared console; give them a moment to shut down cleanly,
    # then end whatever is left, including the Python process under uv.
    $ErrorActionPreference = 'Continue'
    Write-Host 'Stopping...'
    foreach ($p in $procs) {
        if (-not $p.WaitForExit(5000)) { taskkill.exe /PID $p.Id /T /F 2>$null | Out-Null }
    }
}
if ($failed) { exit 1 }
