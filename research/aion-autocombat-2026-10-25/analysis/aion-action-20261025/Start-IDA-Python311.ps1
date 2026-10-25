$ErrorActionPreference = 'Stop'
$idaResearchRoot = 'D:\TOOL\ANTI\IDA\IDA_Pro_v8.3_Portable'
$idaProgram = Join-Path $idaResearchRoot 'ida64.exe'
$pythonResearchRoot = Join-Path $idaResearchRoot 'python311'
$database = 'D:\RVE\.codex\local\aion-tw-20261019\Game-rea.i64'
foreach ($requiredPath in @($idaProgram, (Join-Path $pythonResearchRoot 'python3.dll'), (Join-Path $pythonResearchRoot 'python311.dll'), $database)) {
    if (-not (Test-Path -LiteralPath $requiredPath)) { throw "Required local file missing: $requiredPath" }
}
$existing = @(Get-Process -Name ida64 -ErrorAction SilentlyContinue)
if ($existing.Count -gt 0) { throw 'IDA is still open. This launcher never closes a user database and will not start another instance.' }
$startInfo = New-Object System.Diagnostics.ProcessStartInfo
$startInfo.FileName = $idaProgram
$startInfo.Arguments = '"' + $database + '"'
$startInfo.WorkingDirectory = $idaResearchRoot
$startInfo.UseShellExecute = $false
$startInfo.EnvironmentVariables['PATH'] = $pythonResearchRoot + ';' + $idaResearchRoot + ';' + $env:PATH
$startInfo.EnvironmentVariables['PYTHONHOME'] = $pythonResearchRoot
$startInfo.EnvironmentVariables.Remove('PYTHONPATH')
$idaChild = [System.Diagnostics.Process]::Start($startInfo)
$record = [ordered]@{
    pid = $idaChild.Id
    executable = $idaProgram
    requestedDatabase = $database
    childPythonHome = $pythonResearchRoot
    startedUtc = $idaChild.StartTime.ToUniversalTime().ToString('o')
    rpcStarted = $false
    databaseSavedOrClosed = $false
    globalEnvironmentChanged = $false
    autorunAdded = $false
    note = 'Interactive local IDA launch; validate loaded Python modules and actual database before REA use.'
}
$record | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'ida-launch.json') -Encoding UTF8
$record | ConvertTo-Json
