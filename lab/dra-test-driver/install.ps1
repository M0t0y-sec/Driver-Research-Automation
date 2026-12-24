<#
.SYNOPSIS
    Install or remove the DraTestDriver test driver inside the guest VM.

.DESCRIPTION
    Run this from an elevated PowerShell prompt inside the disposable guest VM.
    Never run it on a host you care about.

    install:
      1. Trusts the test-signing certificate in LocalMachine\Root and
         LocalMachine\TrustedPublisher.
      2. Copies the .sys into %SystemRoot%\System32\drivers.
      3. Registers and starts the kernel service DraTestDriver.

    remove:
      1. Stops and deletes the DraTestDriver service.
      2. Deletes the copied .sys.
      3. Removes the trusted test certificate.

.EXAMPLE
    .\install.ps1 -Action install -CertPath .\DraTestDriver.cer -SysPath .\DraTestDriver.sys
    .\install.ps1 -Action remove
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('install', 'remove')]
    [string]$Action,

    [string]$CertPath,
    [string]$SysPath
)

$ErrorActionPreference = 'Stop'

$ServiceName = 'DraTestDriver'
$CertSubject = 'CN=DraTestDriverTest'
$DriverDir = Join-Path $env:SystemRoot 'System32\drivers'
$DriverPath = Join-Path $DriverDir "$ServiceName.sys"

function Assert-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator rights are required. Open PowerShell as Administrator and retry.'
    }
}

function Remove-ServiceIfPresent {
    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $service) {
        return
    }
    if ($service.Status -ne 'Stopped') {
        & sc.exe stop $ServiceName | Out-Null
        Start-Sleep -Seconds 2
    }
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe delete failed with exit code $LASTEXITCODE."
    }
}

function Install-Driver {
    if (-not $CertPath) { throw '-CertPath is required for -Action install.' }
    if (-not $SysPath) { throw '-SysPath is required for -Action install.' }
    $certFile = (Resolve-Path -LiteralPath $CertPath).Path
    $sysFile = (Resolve-Path -LiteralPath $SysPath).Path

    $testsigning = (& bcdedit.exe /enum '{current}' | Select-String -Pattern 'testsigning') -join "`n"
    if ($testsigning -notmatch 'Yes') {
        Write-Warning 'testsigning is not enabled. Run "bcdedit /set testsigning on" and reboot the guest first.'
    }

    Import-Certificate -FilePath $certFile -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
    Import-Certificate -FilePath $certFile -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' | Out-Null

    Remove-ServiceIfPresent
    if (-not (Test-Path -LiteralPath $DriverDir)) {
        New-Item -ItemType Directory -Path $DriverDir -Force | Out-Null
    }
    Copy-Item -LiteralPath $sysFile -Destination $DriverPath -Force

    & sc.exe create $ServiceName type= kernel start= demand binPath= $DriverPath | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe create failed with exit code $LASTEXITCODE."
    }
    & sc.exe start $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Driver failed to start (sc.exe exit code $LASTEXITCODE). Check that test signing is on, Secure Boot and HVCI are disabled, and the Code Integrity event log."
    }
    Write-Host 'Driver loaded.'
}

function Remove-Driver {
    Remove-ServiceIfPresent
    if (Test-Path -LiteralPath $DriverPath) {
        Remove-Item -LiteralPath $DriverPath -Force
    }
    foreach ($store in @('Cert:\LocalMachine\Root', 'Cert:\LocalMachine\TrustedPublisher')) {
        Get-ChildItem -Path $store |
            Where-Object { $_.Subject -eq $CertSubject } |
            Remove-Item -Force
    }
    Write-Host 'Driver removed.'
}

Assert-Elevated
switch ($Action) {
    'install' { Install-Driver }
    'remove'  { Remove-Driver }
}
