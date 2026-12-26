<#
.SYNOPSIS
    Publishes all 24 FerroAuth workspace crates to crates.io in strict topological order.

.DESCRIPTION
    Publishes every FerroAuth crate from Layer 0 leaves up to Layer 7 binaries.
    - Never accepts or logs Cargo registry tokens; authenticate beforehand via
      `cargo login` (Windows Credential Manager) or `$env:CARGO_REGISTRY_TOKEN`.
    - Automatically skips crates whose target version is already live on crates.io.
    - Automatically detects crates.io HTTP 429 rate-limit responses (brand-new crates
      have a burst of 5, then 1 every 10 minutes), parses the server's retry-after
      timestamp when available, waits, and retries.
    - Automatically retries transient sparse-index propagation lags between layers.

.EXAMPLE
    .\scripts\publish-crates.ps1 -DryRun

.EXAMPLE
    .\scripts\publish-crates.ps1

.EXAMPLE
    .\scripts\publish-crates.ps1 -StartFrom ferro-auth
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [string]$StartFrom = "",
    [string]$Version = "",
    [int]$DelaySeconds = 25,
    [int]$RateLimitWaitSeconds = 615,
    [switch]$AllowDirty
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Ensure user/machine PATH is visible in non-interactive shells
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $RepoRoot

try {
    if (-not $Version) {
        $rootToml = Get-Content (Join-Path $RepoRoot "Cargo.toml") -Raw
        if ($rootToml -match '(?m)^version\s*=\s*"([^"]+)"') {
            $Version = $Matches[1]
        } else {
            throw "Could not determine workspace version from Cargo.toml; pass -Version explicitly."
        }
    }

    # Exact 7-layer acyclic publication order (all normal AND dev dependencies flow strictly upward)
    $Crates = @(
        # Layer 0 (Leaves)
        @{ Name = "ferro-auth-core";             Layer = 0 },
        @{ Name = "ferro-auth-crypto";           Layer = 0 },
        @{ Name = "ferro-auth-utils";            Layer = 0 },
        # Layer 1
        @{ Name = "ferro-auth-access";           Layer = 1 },
        @{ Name = "ferro-auth-i18n";             Layer = 1 },
        @{ Name = "ferro-auth-telemetry";        Layer = 1 },
        @{ Name = "ferro-auth-oauth2";           Layer = 1 },
        @{ Name = "ferro-auth-client";           Layer = 1 },
        @{ Name = "ferro-auth-adapters";         Layer = 1 },
        # Layer 2
        @{ Name = "ferro-auth-cimd";             Layer = 2 },
        @{ Name = "ferro-auth-social-providers"; Layer = 2 },
        # Layer 3 (Main Engine)
        @{ Name = "ferro-auth";                  Layer = 3 },
        # Layer 4 (Built-in Plugins)
        @{ Name = "ferro-auth-plugins-auth";     Layer = 4 },
        @{ Name = "ferro-auth-plugins-org";      Layer = 4 },
        @{ Name = "ferro-auth-plugins-web";      Layer = 4 },
        # Layer 5 (Standalone Ecosystem)
        @{ Name = "ferro-auth-api-key";          Layer = 5 },
        @{ Name = "ferro-auth-passkey";          Layer = 5 },
        @{ Name = "ferro-auth-stripe";           Layer = 5 },
        @{ Name = "ferro-auth-sso";              Layer = 5 },
        @{ Name = "ferro-auth-oauth-provider";   Layer = 5 },
        # Layer 6 (Extensions)
        @{ Name = "ferro-auth-scim";             Layer = 6 },
        @{ Name = "ferro-auth-mcp";              Layer = 6 },
        # Layer 7 (Binaries)
        @{ Name = "ferro-auth-cli";              Layer = 7 },
        @{ Name = "ferro-auth-server";           Layer = 7 }
    )

    function Test-CrateVersionPublished {
        param([string]$CrateName, [string]$CrateVersion)
        $url = "https://crates.io/api/v1/crates/$CrateName/$CrateVersion"
        try {
            $resp = Invoke-WebRequest -Uri $url -Method Get -UseBasicParsing -TimeoutSec 20 `
                -Headers @{ "User-Agent" = "ferro-auth-release-script (https://github.com/signsecure/ferro-auth)" }
            return ($resp.StatusCode -eq 200)
        } catch {
            $status = $null
            if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
                $status = [int]$_.Exception.Response.StatusCode
            }
            if ($status -eq 404) {
                return $false
            }
            Write-Warning "Could not query crates.io for $CrateName@$CrateVersion ($($_.Exception.Message)); proceeding."
            return $false
        }
    }

    function Get-RetryDelaySeconds {
        param([string]$OutputText, [int]$FallbackSeconds)
        # crates.io format: "Please try again after Fri, 25 Dec 2026 17:30:00 GMT"
        if ($OutputText -match '(?i)try again after\s+([A-Za-z]{3},\s+\d{1,2}\s+[A-Za-z]{3}\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+GMT)') {
            try {
                $retryUtc = [DateTimeOffset]::Parse($Matches[1], [System.Globalization.CultureInfo]::InvariantCulture)
                $delta = [int][Math]::Ceiling(($retryUtc - [DateTimeOffset]::UtcNow).TotalSeconds) + 15
                if ($delta -gt 0 -and $delta -lt 7200) {
                    return $delta
                }
            } catch {
                # Fall back to configured default wait
            }
        }
        return $FallbackSeconds
    }

    if ($StartFrom) {
        $found = $false
        foreach ($entry in $Crates) {
            if ($entry.Name -eq $StartFrom) { $found = $true; break }
        }
        if (-not $found) {
            throw "Unknown crate passed to -StartFrom: '$StartFrom'"
        }
    }

    Write-Host "=== FerroAuth crates.io Publication Plan (v$Version) ===" -ForegroundColor Cyan
    Write-Host "Mode: $(if ($DryRun) { 'DRY RUN (no uploads)' } else { 'LIVE PUBLISH' })"
    Write-Host "Total crates: $($Crates.Count)"
    Write-Host ""

    $started = (-not $StartFrom)
    $index = 0
    $publishedCount = 0
    $skippedCount = 0

    foreach ($entry in $Crates) {
        $index++
        $name = $entry.Name
        $layer = $entry.Layer

        if (-not $started) {
            if ($name -eq $StartFrom) {
                $started = $true
            } else {
                Write-Host ("[{0,2}/{1}] [SKIP -StartFrom] Layer {2}: {3}" -f $index, $Crates.Count, $layer, $name) -ForegroundColor DarkGray
                $skippedCount++
                continue
            }
        }

        if ($DryRun) {
            Write-Host ("[{0,2}/{1}] [DRY-RUN] Layer {2}: {3}@{4}" -f $index, $Crates.Count, $layer, $name, $Version) -ForegroundColor Yellow
            $pkgArgs = @("package", "--list", "-p", $name)
            if ($AllowDirty) { $pkgArgs += "--allow-dirty" }
            $files = & cargo @pkgArgs
            if ($LASTEXITCODE -ne 0) {
                throw "cargo package --list failed for $name"
            }
            Write-Host ("         files={0}" -f $files.Count)

            if ($layer -eq 0) {
                $pubArgs = @("publish", "--dry-run", "-p", $name)
                if ($AllowDirty) { $pubArgs += "--allow-dirty" }
                & cargo @pubArgs
                if ($LASTEXITCODE -ne 0) {
                    throw "cargo publish --dry-run failed for leaf crate $name"
                }
            } else {
                # Non-leaf crates depend on unpublished sibling 0.1.0 crates, so package with --no-verify --exclude-lockfile
                $tarArgs = @("package", "--no-verify", "--exclude-lockfile", "-p", $name)
                if ($AllowDirty) { $tarArgs += "--allow-dirty" }
                & cargo @tarArgs
                if ($LASTEXITCODE -ne 0) {
                    throw "cargo package --no-verify --exclude-lockfile failed for $name"
                }
            }
            continue
        }

        if (Test-CrateVersionPublished -CrateName $name -CrateVersion $Version) {
            Write-Host ("[{0,2}/{1}] [ALREADY LIVE] Layer {2}: {3}@{4}" -f $index, $Crates.Count, $layer, $name, $Version) -ForegroundColor Green
            $skippedCount++
            continue
        }

        $attempt = 0
        $indexRetries = 0
        while ($true) {
            $attempt++
            Write-Host ("[{0,2}/{1}] [PUBLISHING] Layer {2}: {3}@{4} (attempt {5})" -f $index, $Crates.Count, $layer, $name, $Version, $attempt) -ForegroundColor Cyan

            $pubArgs = @("publish", "-p", $name)
            if ($AllowDirty) { $pubArgs += "--allow-dirty" }

            # Capture merged stdout/stderr without raising terminating NativeCommandError on stderr
            $prevPref = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $outLines = & cargo @pubArgs 2>&1
            $exitCode = $LASTEXITCODE
            $ErrorActionPreference = $prevPref

            $outText = ($outLines | ForEach-Object { $_.ToString() }) -join "`n"
            if ($outText) { Write-Host $outText }

            if ($exitCode -eq 0) {
                Write-Host ("[{0,2}/{1}] [PUBLISHED] {2}@{3}" -f $index, $Crates.Count, $name, $Version) -ForegroundColor Green
                $publishedCount++
                break
            }

            if ($outText -match '(?i)already uploaded|already exists') {
                Write-Host ("[{0,2}/{1}] [ALREADY LIVE] {2}@{3}" -f $index, $Crates.Count, $name, $Version) -ForegroundColor Green
                $skippedCount++
                break
            }

            if ($outText -match '(?i)429 Too Many Requests|rate limit|try again after') {
                $waitSec = Get-RetryDelaySeconds -OutputText $outText -FallbackSeconds $RateLimitWaitSeconds
                $resumeAt = (Get-Date).AddSeconds($waitSec).ToString("HH:mm:ss")
                Write-Warning "crates.io rate limit hit for $name. Waiting ${waitSec}s (resuming around $resumeAt)..."
                Start-Sleep -Seconds $waitSec
                continue
            }

            if (($outText -match '(?i)failed to select a version|no matching package named') -and ($indexRetries -lt 6)) {
                $indexRetries++
                Write-Warning "Waiting 30s for crates.io sparse index propagation (retry $indexRetries/6)..."
                Start-Sleep -Seconds 30
                continue
            }

            throw "cargo publish failed for $name (exit $exitCode)."
        }

        if ($index -lt $Crates.Count -and $DelaySeconds -gt 0) {
            Write-Host "         Waiting ${DelaySeconds}s for crates.io index propagation..." -ForegroundColor DarkGray
            Start-Sleep -Seconds $DelaySeconds
        }
    }

    Write-Host ""
    if ($DryRun) {
        Write-Host "Dry-run complete: all $($Crates.Count) crates packaged cleanly (Layer 0 leaves verified with cargo publish --dry-run)." -ForegroundColor Green
    } else {
        Write-Host "Done: published=$publishedCount, skipped=$skippedCount, total=$($Crates.Count)." -ForegroundColor Green
    }
} finally {
    Pop-Location
}
