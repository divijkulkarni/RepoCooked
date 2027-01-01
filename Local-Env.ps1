# Dot-source in a project PowerShell session. No persistent user or system edits.
$repoCookedRoot = $PSScriptRoot
$repoCookedLocal = Join-Path $repoCookedRoot '.local'
foreach ($folder in 'tmp','cache\pip','cache\npm','cache\uv','cache\xdg','cache\ruff','benchmarks','patches','logs','verification') {
    [void][IO.Directory]::CreateDirectory((Join-Path $repoCookedLocal $folder))
}
$env:REPOCOOKED_ROOT = $repoCookedRoot
$env:RC_LOCAL = $repoCookedLocal
$env:TEMP = $env:TMP = $env:TMPDIR = Join-Path $repoCookedLocal 'tmp'
$env:PIP_CACHE_DIR = Join-Path $repoCookedLocal 'cache\pip'
$env:NPM_CONFIG_CACHE = Join-Path $repoCookedLocal 'cache\npm'
$env:UV_CACHE_DIR = Join-Path $repoCookedLocal 'cache\uv'
$env:XDG_CACHE_HOME = Join-Path $repoCookedLocal 'cache\xdg'
$env:RUFF_CACHE_DIR = Join-Path $repoCookedLocal 'cache\ruff'
$env:JOBLIB_TEMP_FOLDER = $env:TEMP
$env:PYTHONUTF8 = '1'
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PIP_DISABLE_PIP_VERSION_CHECK = '1'
$env:VIRTUAL_ENV = Join-Path $repoCookedRoot '.venv'
$repoCookedBin = Join-Path $env:VIRTUAL_ENV 'Scripts'
if (($env:Path -split ';')[0] -ne $repoCookedBin -or ($env:Path -split ';')[1] -ne "$repoCookedLocal\tools\gitleaks") {
    $env:Path = "$repoCookedBin;$repoCookedLocal\tools\gitleaks;$env:Path"
}
Set-Location -LiteralPath $repoCookedRoot

