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
# Advanced Detection Rules

Write-Host ""
Write-Host "=== Advanced Detection Rules ===" -ForegroundColor Cyan

$advancedAlerts = @()


$validEvents = foreach ($line in $lines) {

    if ($line -match '^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \w+ (Login failed|Login successful) user=(\S+) ip=(\S+)$') {

        # Save regex matches before running other regex checks
        $timestamp = $matches[1]
        $action = $matches[2]
        $user = $matches[3]
        $ip = $matches[4]

        $eventTime = [datetime]::MinValue

        $validTime = [datetime]::TryParse(
            $timestamp,
            [ref]$eventTime
        )

        $parsedIP = $null

        $validIP = [System.Net.IPAddress]::TryParse(
            $ip,
            [ref]$parsedIP
        )

        $validUser = $user -match '^[a-zA-Z0-9_.-]+$'

        if ($validTime -and $validUser -and $validIP) {

            [PSCustomObject]@{
                Time   = $eventTime
                Action = $action
                User   = $user
                IP     = $ip
            }
        }
    }
}


# Rule 1: Possible Account Compromise
Write-Host "Valid events: $(@($validEvents).Count)"
$validEvents | Format-Table Time, Action, User, IP

$failedEvents = $validEvents | Where-Object {
    $_.Action -eq "Login failed"
}

$successfulEvents = $validEvents | Where-Object {
    $_.Action -eq "Login successful"
}

foreach ($success in $successfulEvents) {

    $previousFailures = @($failedEvents | Where-Object {
        $_.IP -eq $success.IP -and
        $_.User -eq $success.User -and
        $_.Time -ge $success.Time.AddMinutes(-10) -and
        $_.Time -lt $success.Time
    })

    if ($previousFailures.Count -ge 3) {

        $alert = [PSCustomObject]@{
            RuleName = "POSSIBLE_ACCOUNT_COMPROMISE"
            Severity = "WARNING"
            IPAddress = $success.IP
            Username = $success.User
            FirstSeen = ($previousFailures | Sort-Object Time | Select-Object -First 1).Time
            LastSeen = $success.Time
            Evidence = "$($previousFailures.Count) failed attempts followed by successful login"
        }

        $advancedAlerts += $alert

        Write-Host "WARNING: POSSIBLE_ACCOUNT_COMPROMISE - $($success.User) - $($success.IP)" -ForegroundColor Red
    }
}

# Rule 2: Possible Password Spray

$uniqueIPs = $failedEvents | Select-Object -ExpandProperty IP -Unique

foreach ($ip in $uniqueIPs) {

    $ipEvents = @($failedEvents | Where-Object {
        $_.IP -eq $ip
    } | Sort-Object Time)

    for ($i = 0; $i -lt $ipEvents.Count; $i++) {

        $windowEvents = @($ipEvents | Where-Object {
            $_.Time -ge $ipEvents[$i].Time -and
            $_.Time -le $ipEvents[$i].Time.AddMinutes(10)
        })

        $uniqueUsers = @($windowEvents | Select-Object -ExpandProperty User -Unique)

        if ($uniqueUsers.Count -ge 3) {

            $alert = [PSCustomObject]@{
                RuleName = "POSSIBLE_PASSWORD_SPRAY"
                Severity = "WARNING"
                IPAddress = $ip
                Username = ($uniqueUsers -join ";")
                FirstSeen = $windowEvents[0].Time
                LastSeen = $windowEvents[-1].Time
                Evidence = "$($uniqueUsers.Count) different accounts targeted"
            }

            $advancedAlerts += $alert
            Write-Host "WARNING: POSSIBLE_PASSWORD_SPRAY - $ip" -ForegroundColor Red

            break
        }
    }
}
# Rule 3: Invalid Log Entries

foreach ($line in $lines) {

    if ($line -match 'Login (failed|successful)') {

        $isInvalid = $false
        $reason = ""

        if ($line -notmatch '^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \w+ Login (?:failed|successful) user=(\S+) ip=(\S+)$') {

            $isInvalid = $true
            $reason = "Invalid log format"

        }
        else {

            $timestamp = [datetime]::MinValue
            $validTime = [datetime]::TryParse(
                $matches[1],
                [ref]$timestamp
            )

            $user = $matches[2]
            $ip = $matches[3]

            $parsedIP = $null
            $validIP = [System.Net.IPAddress]::TryParse(
                $ip,
                [ref]$parsedIP
            )

            if (-not $validTime) {
                $isInvalid = $true
                $reason = "Invalid timestamp"
            }
            elseif ($user -notmatch '^[a-zA-Z0-9_.-]+$') {
                $isInvalid = $true
                $reason = "Invalid username"
            }
            elseif (-not $validIP) {
                $isInvalid = $true
                $reason = "Invalid IP address"
            }
        }

        if ($isInvalid) {

            $advancedAlerts += [PSCustomObject]@{
                RuleName = "INVALID_LOG_ENTRY"
                Severity = "WARNING"
                IPAddress = $ip
                Username = $user
                FirstSeen = $timestamp
                LastSeen = $timestamp
                Evidence = $reason
            }

            Write-Host "INVALID_LOG_ENTRY: $reason" -ForegroundColor Red
        }
    }
}
# Export advanced alerts

$advancedAlertsFile = Join-Path $outputDir "advanced_alerts.csv"

$advancedAlerts | Export-Csv -Path $advancedAlertsFile 

Write-Log "INFO" "Advanced alerts exported: $advancedAlertsFile"

Write-Host "Advanced alerts exported successfully." -ForegroundColor Green

$errors = $lines | Where-Object {
    $_ -match '\bERROR\b'
}

foreach ($errorLine in $errors) {
    Write-Host $errorLine -ForegroundColor Green Yellow
}
Write-Log "INFO" "Analysis completed"
Write-Host ""

