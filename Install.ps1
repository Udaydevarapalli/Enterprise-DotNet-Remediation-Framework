<#
.SYNOPSIS
    Generic Microsoft .NET Remediation v4 for SCCM Package Model.

.DESCRIPTION
    - Supports x64 and x86.
    - Supports .NET Runtime, ASP.NET Core Runtime, Windows Desktop Runtime, and .NET SDK.
    - Uses registry only for uninstall commands.
    - Uses dotnet CLI output as the source of truth for runtime/SDK versions.
    - Removes End-of-Support versions when enabled in Config.json.
    - Installs latest approved version only if that component already existed, unless InstallMissingComponents=true.
    - Optionally removes older supported patch versions after latest version validates.

.NOTES
    SCCM Program Command:
    powershell.exe -ExecutionPolicy Bypass -NoProfile -File Install.ps1

    Log:
    C:\Windows\Temp\DotNetRemediation.log
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition
$ConfigPath = Join-Path $ScriptRoot 'Config.json'
$FilesPath  = Join-Path $ScriptRoot 'Files'

$script:Failed = $false
$script:RebootRequired = $false
$script:Actions = New-Object System.Collections.Generic.List[string]

function Write-Log {
    param(
        [Parameter(Mandatory=$true)][string]$Message,
        [ValidateSet('INFO','WARN','ERROR','SUCCESS')][string]$Level = 'INFO'
    )
    $line = "{0} [{1}] {2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    # Use Write-Host instead of Write-Output so log messages do not pollute function return values.
    # This fixes false failure messages where exit code 0 was interpreted as an object array.
    Write-Host $line
    try { Add-Content -Path $script:LogPath -Value $line -Encoding UTF8 } catch {}
}

function Get-SafeVersion {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    if ($Value -match '(\d+\.\d+\.\d+)') {
        try { return [version]$matches[1] } catch { return $null }
    }
    if ($Value -match '(\d+\.\d+)') {
        try { return [version]("$($matches[1]).0") } catch { return $null }
    }
    return $null
}

function Get-DisplayVersionFromName {
    param([string]$DisplayName)
    return Get-SafeVersion -Value $DisplayName
}

function Get-ArchitectureFromEntry {
    param([string]$DisplayName, [string]$RegistryView)
    if ($DisplayName -match '\(x86\)') { return 'x86' }
    if ($DisplayName -match '\(x64\)') { return 'x64' }
    if ($RegistryView -eq 'WOW6432Node') { return 'x86' }
    return 'x64'
}

function Get-DotNetProductType {
    param([string]$DisplayName)
    if ([string]::IsNullOrWhiteSpace($DisplayName)) { return $null }

    # Runtime packages only. Exclude targeting packs, apphost packs, hostfxr, templates, and tool bundles.
    if ($DisplayName -like 'Microsoft .NET Runtime -*') { return 'Runtime' }
    if ($DisplayName -like 'Microsoft ASP.NET Core*Shared Framework*') { return 'AspNetRuntime' }
    if ($DisplayName -like 'Microsoft ASP.NET Core Runtime*') { return 'AspNetRuntime' }
    if ($DisplayName -like 'Microsoft Windows Desktop Runtime -*') { return 'DesktopRuntime' }
    if ($DisplayName -like 'Microsoft .NET SDK*') { return 'SDK' }
    return $null
}

function Get-DotNetRegistryInventory {
    $items = @()
    $locations = @(
        @{ Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; View='Native' },
        @{ Path='HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; View='WOW6432Node' }
    )

    foreach ($loc in $locations) {
        try {
            $entries = Get-ItemProperty -Path $loc.Path -ErrorAction SilentlyContinue
            foreach ($e in $entries) {
                $dn = [string]$e.DisplayName
                $type = Get-DotNetProductType -DisplayName $dn
                if (-not $type) { continue }
                $verFromName = Get-DisplayVersionFromName -DisplayName $dn
                $ver = $verFromName
                if (-not $ver) { $ver = Get-SafeVersion -Value ([string]$e.DisplayVersion) }
                if (-not $ver) { continue }

                $arch = Get-ArchitectureFromEntry -DisplayName $dn -RegistryView $loc.View
                $items += [PSCustomObject]@{
                    DisplayName          = $dn
                    Type                 = $type
                    Version              = $ver
                    Arch                 = $arch
                    DisplayVersion       = [string]$e.DisplayVersion
                    UninstallString      = [string]$e.UninstallString
                    QuietUninstallString = [string]$e.QuietUninstallString
                    RegistryView         = $loc.View
                    PSPath               = [string]$e.PSPath
                }
            }
        } catch {
            Write-Log "Registry inventory failed for $($loc.Path): $($_.Exception.Message)" 'WARN'
        }
    }

    # De-duplicate entries that appear twice with same display name/version/arch/type.
    return $items | Sort-Object Type, Arch, Version, DisplayName -Unique
}

function Get-DotNetExePath {
    param([ValidateSet('x64','x86')][string]$Arch)
    if ($Arch -eq 'x64') {
        $p = 'C:\Program Files\dotnet\dotnet.exe'
    } else {
        $p = 'C:\Program Files (x86)\dotnet\dotnet.exe'
    }
    if (Test-Path $p) { return $p }
    return $null
}

function Get-DotNetCliInventory {
    $items = @()
    foreach ($arch in @('x64','x86')) {
        $dotnet = Get-DotNetExePath -Arch $arch
        if (-not $dotnet) { continue }

        try {
            $runtimeLines = & $dotnet --list-runtimes 2>$null
            foreach ($line in $runtimeLines) {
                if ($line -match '^(?<Name>\S+)\s+(?<Version>\d+\.\d+\.\d+)\s+\[') {
                    $items += [PSCustomObject]@{
                        Category='Runtime'
                        Name=$matches.Name
                        Version=[version]$matches.Version
                        Arch=$arch
                        Raw=$line
                    }
                }
            }
        } catch {
            Write-Log ("dotnet --list-runtimes failed for {0}: {1}" -f $arch, $_.Exception.Message) 'WARN'
        }

        try {
            $sdkLines = & $dotnet --list-sdks 2>$null
            foreach ($line in $sdkLines) {
                if ($line -match '^(?<Version>\d+\.\d+\.\d+)\s+\[') {
                    $items += [PSCustomObject]@{
                        Category='SDK'
                        Name='SDK'
                        Version=[version]$matches.Version
                        Arch=$arch
                        Raw=$line
                    }
                }
            }
        } catch {
            Write-Log ("dotnet --list-sdks failed for {0}: {1}" -f $arch, $_.Exception.Message) 'WARN'
        }
    }
    return $items
}

function Get-HighestCliVersion {
    param(
        [array]$CliInventory,
        [string]$ComponentType,
        [string]$RuntimeName,
        [ValidateSet('x64','x86')][string]$Arch
    )

    if ($ComponentType -eq 'SDK') {
        $matches = $CliInventory | Where-Object { $_.Category -eq 'SDK' -and $_.Arch -eq $Arch }
    } else {
        $matches = $CliInventory | Where-Object { $_.Category -eq 'Runtime' -and $_.Name -eq $RuntimeName -and $_.Arch -eq $Arch }
    }

    if (-not $matches) { return $null }
    return ($matches | Sort-Object Version -Descending | Select-Object -First 1).Version
}

function Test-CliVersionPresent {
    param(
        [array]$CliInventory,
        [string]$ComponentType,
        [string]$RuntimeName,
        [ValidateSet('x64','x86')][string]$Arch,
        [version]$RequiredVersion
    )
    $highest = Get-HighestCliVersion -CliInventory $CliInventory -ComponentType $ComponentType -RuntimeName $RuntimeName -Arch $Arch
    return ($highest -and $highest -ge $RequiredVersion)
}

function Convert-UninstallCommand {
    param([string]$Command)
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }

    $cmd = $Command.Trim()
    if ($cmd -match '^"(?<Path>[^"]+)"\s*(?<Args>.*)$') {
        $file = $matches.Path
        $args = $matches.Args
    } else {
        $parts = $cmd -split '\s+', 2
        $file = $parts[0]
        $args = if ($parts.Count -gt 1) { $parts[1] } else { '' }
    }

    # Convert MSI uninstall strings to silent uninstall.
    if ($file -match 'msiexec(\.exe)?$' -or $cmd -match 'MsiExec') {
        $productCode = $null
        if ($cmd -match '(\{[0-9A-Fa-f\-]{36}\})') { $productCode = $matches[1] }
        if ($productCode) {
            return [PSCustomObject]@{ File='msiexec.exe'; Args="/x $productCode /qn /norestart" }
        }
    }

    # Microsoft .NET bundle uninstallers support these parameters.
    if ($args -notmatch '/quiet') { $args = "$args /quiet" }
    if ($args -notmatch '/norestart') { $args = "$args /norestart" }
    if ($args -notmatch '/uninstall' -and $file -match '\.exe$') { $args = "/uninstall $args" }

    return [PSCustomObject]@{ File=$file; Args=$args.Trim() }
}

function Invoke-ProcessLogged {
    param(
        [Parameter(Mandatory=$true)][string]$FilePath,
        [string]$Arguments,
        [string]$Description
    )
    Write-Log "$Description command: `"$FilePath`" $Arguments"
    if (-not (Test-Path $FilePath) -and $FilePath -ne 'msiexec.exe') {
        Write-Log "File not found: $FilePath" 'ERROR'
        $script:Failed = $true
        return 9999
    }

    try {
        $p = Start-Process -FilePath $FilePath -ArgumentList $Arguments -Wait -PassThru -WindowStyle Hidden
        Write-Log "$Description exit code: $($p.ExitCode)"
        if ($p.ExitCode -eq 3010 -or $p.ExitCode -eq 1641) { $script:RebootRequired = $true }
        return $p.ExitCode
    } catch {
        Write-Log "$Description failed: $($_.Exception.Message)" 'ERROR'
        $script:Failed = $true
        return 9999
    }
}

function Uninstall-DotNetProduct {
    param([Parameter(Mandatory=$true)]$Product)

    $raw = if ($Product.QuietUninstallString) { $Product.QuietUninstallString } else { $Product.UninstallString }
    if ([string]::IsNullOrWhiteSpace($raw)) {
        Write-Log "No uninstall string found for $($Product.DisplayName)" 'WARN'
        return $false
    }

    $cmd = Convert-UninstallCommand -Command $raw
    if (-not $cmd) {
        Write-Log "Could not parse uninstall string for $($Product.DisplayName): $raw" 'WARN'
        return $false
    }

    Write-Log "Uninstalling $($Product.DisplayName) [$($Product.Arch)] Version $($Product.Version)"
    $exit = Invoke-ProcessLogged -FilePath $cmd.File -Arguments $cmd.Args -Description "Uninstall $($Product.DisplayName)"
    if ($exit -in @(0,3010,1641)) {
        $script:Actions.Add("Uninstalled $($Product.DisplayName) [$($Product.Arch)]") | Out-Null
        Start-Sleep -Seconds 3
        return $true
    } else {
        Write-Log "Uninstall failed for $($Product.DisplayName) with exit code $exit" 'ERROR'
        $script:Failed = $true
        return $false
    }
}

function Install-DotNetComponent {
    param(
        [Parameter(Mandatory=$true)]$Component,
        [ValidateSet('x64','x86')][string]$Arch
    )

    $installerName = if ($Arch -eq 'x64') { $Component.InstallerX64 } else { $Component.InstallerX86 }
    if ([string]::IsNullOrWhiteSpace($installerName)) {
        Write-Log "No installer configured for $($Component.Name) $Arch" 'WARN'
        return $false
    }

    $installer = Join-Path $FilesPath $installerName
    if (-not (Test-Path $installer)) {
        Write-Log ("Installer missing for {0} {1}: {2}" -f $Component.Name, $Arch, $installer) 'ERROR'
        $script:Failed = $true
        return $false
    }

    $exit = Invoke-ProcessLogged -FilePath $installer -Arguments '/install /quiet /norestart' -Description "Install $($Component.Name) $Arch"
    if ($exit -in @(0,3010,1641)) {
        $script:Actions.Add("Installed $($Component.Name) $Arch target $($Component.RequiredVersion)") | Out-Null
        Start-Sleep -Seconds 5
        return $true
    } else {
        Write-Log "Install failed for $($Component.Name) $Arch with exit code $exit" 'ERROR'
        $script:Failed = $true
        return $false
    }
}

function Write-RegistryInventoryLog {
    param([array]$Inventory, [string]$Title)
    Write-Log "========== $Title Registry Inventory =========="
    if (-not $Inventory -or $Inventory.Count -eq 0) {
        Write-Log 'No .NET products found in Programs and Features registry inventory.' 'WARN'
        return
    }
    foreach ($i in ($Inventory | Sort-Object Type, Arch, Version, DisplayName)) {
        Write-Log "$($i.DisplayName) | Type=$($i.Type) | ParsedVersion=$($i.Version) | MSI/DisplayVersion=$($i.DisplayVersion) | Arch=$($i.Arch)"
    }
}

function Write-CliInventoryLog {
    param([array]$Inventory, [string]$Title)
    Write-Log "========== $Title dotnet CLI Inventory =========="
    if (-not $Inventory -or $Inventory.Count -eq 0) {
        Write-Log 'No dotnet CLI inventory found.' 'WARN'
        return
    }
    foreach ($i in ($Inventory | Sort-Object Arch, Category, Name, Version)) {
        Write-Log "$($i.Arch) | $($i.Category) | $($i.Name) | $($i.Version) | $($i.Raw)"
    }
}

# ---------------- Main ----------------

if (-not (Test-Path $ConfigPath)) {
    Write-Host "Config.json not found at $ConfigPath"
    exit 2
}

$Config = Get-Content $ConfigPath -Raw | ConvertFrom-Json
$script:LogPath = if ($Config.LogPath) { [string]$Config.LogPath } else { 'C:\Windows\Temp\DotNetRemediation.log' }
try { New-Item -Path (Split-Path $script:LogPath -Parent) -ItemType Directory -Force | Out-Null } catch {}

Write-Log '============================================================'
Write-Log 'Starting Generic Microsoft .NET Remediation v4'
Write-Log "Computer: $env:COMPUTERNAME"
Write-Log "Mode: $($Config.Mode)"
Write-Log '============================================================'

$RegInventory = Get-DotNetRegistryInventory
$CliInventory = Get-DotNetCliInventory
Write-RegistryInventoryLog -Inventory $RegInventory -Title 'Initial'
Write-CliInventoryLog -Inventory $CliInventory -Title 'Initial'

foreach ($Component in $Config.Components) {
    if ($Component.Enabled -ne $true) {
        Write-Log "Skipping disabled component: $($Component.Name)"
        continue
    }

    $required = [version]$Component.RequiredVersion
    $supportedMajor = [int]$Component.SupportedMajorVersion
    Write-Log '------------------------------------------------------------'
    Write-Log "Processing $($Component.Name) target $required"

    foreach ($arch in $Config.Architectures) {
        Write-Log "Checking $($Component.Name) $arch"

        $RegInventory = Get-DotNetRegistryInventory
        $CliInventory = Get-DotNetCliInventory

        $regMatches = @($RegInventory | Where-Object { $_.Type -eq $Component.Type -and $_.Arch -eq $arch })
        $cliHighest = Get-HighestCliVersion -CliInventory $CliInventory -ComponentType $Component.Type -RuntimeName $Component.RuntimeName -Arch $arch

        $componentExists = ($regMatches.Count -gt 0 -or $null -ne $cliHighest)
        if (-not $componentExists -and $Config.InstallMissingComponents -ne $true) {
            Write-Log "$($Component.Name) $arch is not installed. Skipping because InstallMissingComponents=false."
            continue
        }

        # Remove EOS packages from registry inventory.
        if ($Config.RemoveEndOfSupport -eq $true) {
            $eos = @($regMatches | Where-Object { $_.Version.Major -lt $supportedMajor })
            foreach ($product in $eos) {
                Write-Log "EOS detected: $($product.DisplayName) version $($product.Version) $($product.Arch)" 'WARN'
                if ($Config.Mode -eq 'Remediate') {
                    [void](Uninstall-DotNetProduct -Product $product)
                } else {
                    Write-Log "Audit mode: would uninstall $($product.DisplayName)"
                }
            }
        }

        # Refresh after EOS removal.
        $RegInventory = Get-DotNetRegistryInventory
        $CliInventory = Get-DotNetCliInventory
        $cliHighest = Get-HighestCliVersion -CliInventory $CliInventory -ComponentType $Component.Type -RuntimeName $Component.RuntimeName -Arch $arch

        if ($cliHighest) {
            Write-Log "Highest actual $($Component.Name) $arch version from dotnet CLI: $cliHighest"
        } else {
            Write-Log "No actual $($Component.Name) $arch version found from dotnet CLI."
        }

        $needsInstall = $false
        if (-not $cliHighest) {
            if ($componentExists -or $Config.InstallMissingComponents -eq $true -or $Config.InstallLatestAfterEOS -eq $true) { $needsInstall = $true }
        } elseif ($cliHighest.Major -lt $supportedMajor) {
            $needsInstall = $true
        } elseif ($cliHighest.Major -eq $supportedMajor -and $cliHighest -lt $required) {
            $needsInstall = $true
        }

        if ($needsInstall) {
            if ($Config.Mode -eq 'Remediate') {
                [void](Install-DotNetComponent -Component $Component -Arch $arch)
            } else {
                Write-Log "Audit mode: would install $($Component.Name) $arch target $required"
            }
        } else {
            Write-Log "$($Component.Name) $arch is already compliant."
        }

        # Validate with CLI.
        Start-Sleep -Seconds 3
        $CliInventory = Get-DotNetCliInventory
        if (Test-CliVersionPresent -CliInventory $CliInventory -ComponentType $Component.Type -RuntimeName $Component.RuntimeName -Arch $arch -RequiredVersion $required) {
            Write-Log "Validation passed for $($Component.Name) $arch target $required." 'SUCCESS'

            # Cleanup older supported patch versions from Programs and Features, if configured.
            if ($Config.RemoveOlderSupportedPatchVersions -eq $true -and $Config.Mode -eq 'Remediate') {
                $RegInventory = Get-DotNetRegistryInventory
                $oldPatch = @($RegInventory | Where-Object {
                    $_.Type -eq $Component.Type -and $_.Arch -eq $arch -and $_.Version.Major -eq $supportedMajor -and $_.Version -lt $required
                })
                foreach ($product in $oldPatch) {
                    Write-Log "Older supported patch detected after validation: $($product.DisplayName) $($product.Version) $arch" 'WARN'
                    [void](Uninstall-DotNetProduct -Product $product)
                }
            }
        } else {
            # If the component existed before, validation failure matters. If it never existed and InstallMissingComponents=false, it was skipped above.
            Write-Log "Validation failed for $($Component.Name) $arch target $required." 'ERROR'
            $script:Failed = $true
        }
    }
}

$FinalRegInventory = Get-DotNetRegistryInventory
$FinalCliInventory = Get-DotNetCliInventory
Write-RegistryInventoryLog -Inventory $FinalRegInventory -Title 'Final'
Write-CliInventoryLog -Inventory $FinalCliInventory -Title 'Final'

Write-Log '========== Actions Taken =========='
if ($script:Actions.Count -eq 0) {
    Write-Log 'No changes were made.'
} else {
    foreach ($a in $script:Actions) { Write-Log $a }
}

if ($script:Failed) {
    Write-Log 'Completed with failures.' 'ERROR'
    exit 2
}
if ($script:RebootRequired) {
    Write-Log 'Completed successfully. Reboot required.' 'SUCCESS'
    exit 3010
}
Write-Log 'Completed successfully.' 'SUCCESS'
exit 0
