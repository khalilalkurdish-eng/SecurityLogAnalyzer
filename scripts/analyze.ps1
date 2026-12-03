$projectRoot = Split-Path -Parent $PSScriptRoot
$logFile = Join-Path $projectRoot "input\advanced_security.log"
if (-not (Test-Path $logFile)) {
    Write-Host "ERROR: security.log was not found." -ForegroundColor Red
    exit 1
}

if (-not (Test-Path $logFile -PathType Leaf)) {
    Write-Host "ERROR: security.log is not a file." -ForegroundColor Red
    exit 1
}

Write-Host "Log file found: $logFile"
$outputDir = Join-Path $projectRoot "output"

if (-not (Test-Path $outputDir)) {
    New-Item -ItemType Directory -Path $outputDir | Out-Null
}

$analysisLog = Join-Path $outputDir "analysis.log"

function Write-Log {
    param(
        [string]$Level,
        [string]$Message
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $entry = "$timestamp [$Level] $Message"

    Add-Content -Path $analysisLog -Value $entry
    Write-Host $entry
}

Write-Log "INFO" "Analysis started"
Write-Log "INFO" "Reading log file: $logFile"

$lines = Get-Content $logFile

Write-Log "INFO" "Processed $($lines.Count) log lines"

$lines = Get-Content $logFile

$failed = $lines | Where-Object { $_ -match "Login failed" }
$successful = $lines | Where-Object { $_ -match "Login successful" }

Write-Host ""
Write-Host "=== Security Log Analysis ===" -ForegroundColor Cyan
Write-Host "Successful logins: $($successful.Count)" -ForegroundColor Green
Write-Host "Failed logins:     $($failed.Count)" -ForegroundColor Yellow
$failed | ForEach-Object {
    if ($_ -match "user=(\S+)\s+ip=(\S+)") {
        [PSCustomObject]@{
            User = $matches[1]
            IP   = $matches[2]
        }
    }
} | Group-Object User, IP | Sort-Object Count -Descending | Format-Table Count, Name
$grouped = $failed | ForEach-Object {
    if ($_ -match "user=(\S+)\s+ip=(\S+)") {
        [PSCustomObject]@{
            User = $matches[1]
            IP   = $matches[2]
        }
    }
} | Group-Object User, IP

Write-Host ""
Write-Host "=== Suspicious Activity ===" -ForegroundColor Cyan

foreach ($item in $grouped) {
    if ($item.Count -ge 3) {
        Write-Host "WARNING: $($item.Name) - $($item.Count) failed attempts" -ForegroundColor Red
    }
}
# Log suspicious activity
foreach ($item in $grouped) {
    if ($item.Count -ge 3) {
        Write-Log "WARNING" "$($item.Name) - $($item.Count) failed login attempts"
    }
}

# Export failed login lines
$failedLoginsFile = Join-Path $outputDir "failed_logins.log"

$failed | Set-Content -Path $failedLoginsFile

Write-Log "INFO" "Exported $($failed.Count) failed login lines"

# Create security report
$reportFile = Join-Path $outputDir "security_report.csv"

$report = foreach ($item in $grouped) {

    $status = if ($item.Count -ge 3) {
        "WARNING"
    }
    else {
        "INFO"
    }

    [PSCustomObject]@{
        IPAddress   = $item.Group[0].IP
        FailedLogins = $item.Count
        Status      = $status
    }
}

$report | Export-Csv -Path $reportFile 

Write-Log "INFO" "Security report created: $reportFile"
Write-Log "INFO" "Analysis completed"
Write-Host ""
Write-Host "=== Invalid IP Addresses ===" -ForegroundColor Cyan

$invalidIPs = $lines | Where-Object {
    if ($_ -match 'ip=(\S+)') {
        $ip = $matches[1]
        $parsedIP = $null
        -not [System.Net.IPAddress]::TryParse(
            $ip,
            [ref]$parsedIP
        )
    }
}

foreach ($line in $invalidIPs) {
    Write-Host "INVALID IP: $line" -ForegroundColor Red
}

Write-Host ""
Write-Host "=== System Errors ===" -ForegroundColor Cyan

$errors = $lines | Where-Object {
    $_ -match '\bERROR\b'
}

foreach ($errorLine in $errors) {
    Write-Host $errorLine -ForegroundColor Yellow
}