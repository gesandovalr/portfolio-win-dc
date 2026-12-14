
#Requires -Version 5.1

[CmdletBinding()]
param(
    [ValidateSet(
        'Apply',
        'Unlink',
        'Report',
        'Rollback',
        'HostAudit',
        'VerifyHost'
    )]
    [string]$Action = 'Apply',

    [switch]$LinkGPOs,

    [string]$RollbackDirectory = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ============================================================
# CENTRAL CONFIGURATION
# EDIT TARGET OUs HERE
# ============================================================

$Config = @{

    DomainFQDN = 'contoso.local'

    # ALL PCI GPOS WILL BE LINKED TO THESE OUs
    TargetOUs = @(
        'OU=CIS-Benchmarks,DC=contoso,DC=local'
        'OU=Domain Controllers,DC=contoso,DC=local'
        # 'OU=Database-Servers,DC=contoso,DC=local'
        # 'OU=Web-Servers,DC=contoso,DC=local'
    )

    Prefix = 'PCI-CDE'

    ReportDirectory = 'C:\PCI-GPO-Reports'

    # Optional WEF subscription manager
    WEFSubscriptionManager = ''

    # Restrict legacy NTLM responses
    RequireNTLMv2 = $true

    # Harden RDP session restrictions
    RestrictRDPSessions = $true
}

# ============================================================
# COMMON FUNCTIONS
# ============================================================

function Write-PCI {
    param([string]$Message)

    Write-Host "[PCI] $Message"
}

function Initialize-PCI {

    Import-Module ActiveDirectory -ErrorAction Stop
    Import-Module GroupPolicy -ErrorAction Stop

    $script:Domain = Get-ADDomain `
        -Identity $Config.DomainFQDN `
        -ErrorAction Stop

    $script:TargetOUs = @(
        $Config.TargetOUs |
        Where-Object {
            -not [string]::IsNullOrWhiteSpace($_)
        } |
        Select-Object -Unique
    )

    if ($TargetOUs.Count -eq 0) {
        throw 'TargetOUs cannot be empty.'
    }

    foreach ($OU in $TargetOUs) {

        $Object = Get-ADOrganizationalUnit `
            -Identity $OU `
            -Server $Domain.PDCEmulator `
            -ErrorAction Stop

        if (-not $Object.DistinguishedName.EndsWith(
            ",$($Domain.DistinguishedName)",
            [System.StringComparison]::OrdinalIgnoreCase
        )) {
            throw "OU is outside configured domain: $OU"
        }

        Write-PCI "Validated OU: $OU"
    }

    New-Item `
        -Path $Config.ReportDirectory `
        -ItemType Directory `
        -Force | Out-Null
}

# ============================================================
# PCI SECURITY POLICY DEFINITIONS
# ============================================================

function Get-PCIDefinitions {

    $Definitions = [ordered]@{

        # ----------------------------------------------------
        # 01 - SECURITY BASELINE
        # PCI DSS REQUIREMENTS 2 / 8
        # ----------------------------------------------------

        '01-Security-Baseline' = @(

            # User Account Control
            @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','EnableLUA','DWord',1),
            @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','ConsentPromptBehaviorAdmin','DWord',2),
            @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','PromptOnSecureDesktop','DWord',1),
            @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','FilterAdministratorToken','DWord',1),
            @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','EnableSecureUIAPaths','DWord',1),

            # Interactive logon
            @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','DontDisplayLastUserName','DWord',1),
            @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','InactivityTimeoutSecs','DWord',900),
            @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','ShutdownWithoutLogon','DWord',0),

            # Authentication
            @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa','NoLMHash','DWord',1),
            @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa','RestrictAnonymous','DWord',1),
            @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa','RestrictAnonymousSAM','DWord',1),
            @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa','EveryoneIncludesAnonymous','DWord',0),

            # Anonymous access
            @('HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','RestrictNullSessAccess','DWord',1)
        )

        # ----------------------------------------------------
        # 02 - AUDIT AND LOGGING
        # PCI DSS REQUIREMENT 10
        # ----------------------------------------------------

        '02-Audit-Logging' = @(

            # Advanced Audit Policy override
            @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa','SCENoApplyLegacyAuditPolicy','DWord',1),

            # Event log maximum sizes - KB
            # Security: 1 GB
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security','MaxSize','String','1048576'),

            # System: 256 MB
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System','MaxSize','String','262144'),

            # Application: 256 MB
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application','MaxSize','String','262144'),

            # Overwrite as needed
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security','Retention','String','0'),

            # PowerShell Script Block Logging
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging','EnableScriptBlockLogging','DWord',1),

            # PowerShell Module Logging
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging','EnableModuleLogging','DWord',1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames','*','String','*'),

            # PowerShell Transcription
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription','EnableTranscripting','DWord',1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription','EnableInvocationHeader','DWord',1),

            # Log command lines in Event 4688
            @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit','ProcessCreationIncludeCmdLine_Enabled','DWord',1)
        )

        # ----------------------------------------------------
        # 03 - NETWORK HARDENING
        # PCI DSS REQUIREMENTS 1 / 2 / 4
        # ----------------------------------------------------

        '03-Network-Hardening' = @(

            # Domain Firewall
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile','EnableFirewall','DWord',1),
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile','DefaultInboundAction','DWord',1),
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile','DefaultOutboundAction','DWord',0),

            # Private Firewall
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile','EnableFirewall','DWord',1),
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile','DefaultInboundAction','DWord',1),
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile','DefaultOutboundAction','DWord',0),

            # Public Firewall
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile','EnableFirewall','DWord',1),
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile','DefaultInboundAction','DWord',1),
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile','DefaultOutboundAction','DWord',0),

            # SMB Protocol Security
            @('HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','SMB1','DWord',0),
            @('HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','RequireSecuritySignature','DWord',1),
            @('HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters','RequireSecuritySignature','DWord',1),

            # Deny insecure guest authentication
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation','AllowInsecureGuestAuth','DWord',0),

            # RDP authentication
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services','UserAuthentication','DWord',1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services','SecurityLayer','DWord',2),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services','MinEncryptionLevel','DWord',3)
        )

        # ----------------------------------------------------
        # 04 - MICROSOFT DEFENDER
        # PCI DSS REQUIREMENT 5
        # ----------------------------------------------------

        '04-Defender-Protection' = @(

            # Real-time protection
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection','DisableRealtimeMonitoring','DWord',0),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection','DisableBehaviorMonitoring','DWord',0),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection','DisableOnAccessProtection','DWord',0),

            # Scan downloads and attachments
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection','DisableIOAVProtection','DWord',0),

            # PUA Protection
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender','PUAProtection','DWord',1),

            # Cloud protection
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet','SpynetReporting','DWord',2),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet','SubmitSamplesConsent','DWord',1)
        )

        # ----------------------------------------------------
        # 05 - ADMINISTRATIVE ACCESS
        # PCI DSS REQUIREMENTS 7 / 8
        # ----------------------------------------------------

        '05-Administrative-Access' = @(

            # Require credentials for RDP sessions
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services','fPromptForPassword','DWord',1),

            # Require Network Level Authentication
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services','UserAuthentication','DWord',1),

            # Disable drive redirection
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services','fDisableCdm','DWord',1),

            # Disable clipboard redirection
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services','fDisableClip','DWord',1)
        )
    }

    if ($Config.RequireNTLMv2) {

        $Definitions['01-Security-Baseline'] += ,@(
            'HKLM\SYSTEM\CurrentControlSet\Control\Lsa',
            'LmCompatibilityLevel',
            'DWord',
            5
        )
    }

    if ($Config.RestrictRDPSessions) {

        $Definitions['05-Administrative-Access'] += ,@(
            'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services',
            'MaxIdleTime',
            'DWord',
            900000
        )

        $Definitions['05-Administrative-Access'] += ,@(
            'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services',
            'MaxDisconnectionTime',
            'DWord',
            900000
        )
    }

    if ($Config.WEFSubscriptionManager) {

        $Definitions['02-Audit-Logging'] += ,@(
            'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager',
            '1',
            'String',
            $Config.WEFSubscriptionManager
        )
    }

    return ,$Definitions
}

# ============================================================
# GPO LINK MANAGEMENT
# MULTIPLE TARGET OUs
# ============================================================

function Set-PCIAllLinks {

    param(
        [Parameter(Mandatory)]
        [object]$GPO,

        [Parameter(Mandatory)]
        [bool]$Enabled
    )

    foreach ($OU in $TargetOUs) {

        $Inheritance = Get-GPInheritance `
            -Target $OU `
            -Domain $Domain.DNSRoot `
            -ErrorAction Stop

        $Existing = @(
            $Inheritance.GpoLinks |
            Where-Object {
                $_.GpoId -eq $GPO.Id
            }
        )

        if ($Enabled) {

            if ($Existing.Count -eq 0) {

                New-GPLink `
                    -Guid $GPO.Id `
                    -Target $OU `
                    -Domain $Domain.DNSRoot `
                    -LinkEnabled Yes `
                    -ErrorAction Stop | Out-Null

                Write-PCI "Linked: $($GPO.DisplayName) -> $OU"
            }
            else {

                Set-GPLink `
                    -Guid $GPO.Id `
                    -Target $OU `
                    -Domain $Domain.DNSRoot `
                    -LinkEnabled Yes `
                    -ErrorAction Stop | Out-Null

                Write-PCI "Enabled existing link: $($GPO.DisplayName) -> $OU"
            }
        }
        elseif ($Existing.Count -gt 0) {

            Remove-GPLink `
                -Guid $GPO.Id `
                -Target $OU `
                -Domain $Domain.DNSRoot `
                -Confirm:$false `
                -ErrorAction Stop | Out-Null

            Write-PCI "Unlinked: $($GPO.DisplayName) -> $OU"
        }
    }
}

# ============================================================
# EXPORT GPO REPORTS AND LINK STATES
# ============================================================

function Export-PCIReports {

    param(
        [System.Collections.IDictionary]$Definitions,
        [string]$Path
    )

    New-Item `
        -Path $Path `
        -ItemType Directory `
        -Force | Out-Null

    foreach ($Suffix in $Definitions.Keys) {

        $Name = "$($Config.Prefix)-$Suffix"

        $GPO = Get-GPO `
            -Name $Name `
            -Domain $Domain.DNSRoot `
            -ErrorAction SilentlyContinue

        if (-not $GPO) {
            continue
        }

        Get-GPOReport `
            -Guid $GPO.Id `
            -Domain $Domain.DNSRoot `
            -ReportType Html `
            -Path (Join-Path $Path "$Name.html")

        Get-GPOReport `
            -Guid $GPO.Id `
            -Domain $Domain.DNSRoot `
            -ReportType Xml `
            -Path (Join-Path $Path "$Name.xml")
    }

    $Links = @(
        foreach ($OU in $TargetOUs) {

            $Inheritance = Get-GPInheritance `
                -Target $OU `
                -Domain $Domain.DNSRoot

            foreach ($Link in $Inheritance.GpoLinks) {

                if ($Link.DisplayName -like "$($Config.Prefix)-*") {

                    [pscustomobject]@{
                        OU = $OU
                        GPO = $Link.DisplayName
                        Enabled = $Link.Enabled
                        Enforced = $Link.Enforced
                    }
                }
            }
        }
    )

    $Links |
        Export-Csv `
            (Join-Path $Path 'GPO-Links.csv') `
            -NoTypeInformation `
            -Encoding UTF8

    Write-PCI "GPO reports exported to $Path"
}

# ============================================================
# CAPTURE ORIGINAL GPO LINK STATES
# ============================================================

function Get-PCILinkSnapshot {

    param(
        [string]$GpoName,
        [guid]$GpoId
    )

    foreach ($OU in $TargetOUs) {

        $Inheritance = Get-GPInheritance `
            -Target $OU `
            -Domain $Domain.DNSRoot

        $Link = @(
            $Inheritance.GpoLinks |
            Where-Object { $_.GpoId -eq $GpoId }
        )

        [pscustomobject]@{
            GPO = $GpoName
            OU = $OU
            Existed = ($Link.Count -gt 0)
            Enabled = if ($Link.Count -gt 0) {
                [bool]$Link[0].Enabled
            } else { $false }
            Enforced = if ($Link.Count -gt 0) {
                [bool]$Link[0].Enforced
            } else { $false }
        }
    }
}

# ============================================================
# ADVANCED AUDIT POLICY
# LOCAL MEMBER SERVER ACTION
# ============================================================

function Set-PCIHostAudit {

    # Audit subcategory GUID, success, failure
    $Audits = @(

        # System
        @('{0CCE9210-69AE-11D9-BED3-505054503030}','enable','enable'),
        @('{0CCE9211-69AE-11D9-BED3-505054503030}','enable','enable'),
        @('{0CCE9212-69AE-11D9-BED3-505054503030}','enable','enable'),
        @('{0CCE9214-69AE-11D9-BED3-505054503030}','enable','enable'),

        # Logon / Logoff
        @('{0CCE9215-69AE-11D9-BED3-505054503030}','enable','enable'),
        @('{0CCE9216-69AE-11D9-BED3-505054503030}','enable','enable'),
        @('{0CCE9217-69AE-11D9-BED3-505054503030}','enable','enable'),
        @('{0CCE921B-69AE-11D9-BED3-505054503030}','enable','disable'),

        # Process creation and privileges
        @('{0CCE922B-69AE-11D9-BED3-505054503030}','enable','disable'),
        @('{0CCE9228-69AE-11D9-BED3-505054503030}','enable','enable'),

        # Policy changes
        @('{0CCE922F-69AE-11D9-BED3-505054503030}','enable','enable'),
        @('{0CCE9230-69AE-11D9-BED3-505054503030}','enable','enable'),

        # Account management
        @('{0CCE9235-69AE-11D9-BED3-505054503030}','enable','enable'),
        @('{0CCE9237-69AE-11D9-BED3-505054503030}','enable','enable'),

        # Object access
        @('{0CCE921D-69AE-11D9-BED3-505054503030}','enable','enable'),
        @('{0CCE921E-69AE-11D9-BED3-505054503030}','enable','enable')
    )

    foreach ($Audit in $Audits) {

        $Output = & auditpol.exe /set `
            "/subcategory:$($Audit[0])" `
            "/success:$($Audit[1])" `
            "/failure:$($Audit[2])" 2>&1

        if ($LASTEXITCODE -ne 0) {
            throw "Audit policy failed: $($Audit[0]) $Output"
        }
    }

    New-Item `
        -Path $Config.ReportDirectory `
        -ItemType Directory `
        -Force | Out-Null

    $AuditOutput = & auditpol.exe /get /category:*

    if ($LASTEXITCODE -ne 0) {
        throw 'Could not verify effective audit policy.'
    }

    $AuditOutput |
        Out-File `
            (Join-Path $Config.ReportDirectory 'Effective-AuditPolicy.txt') `
            -Encoding UTF8

    Write-PCI 'Advanced Audit Policy configured.'
}

# ============================================================
# VERIFY LOCAL SERVER CONFIGURATION
# ============================================================

function Test-PCIHost {

    $Result = [pscustomobject]@{

        ComputerName = $env:COMPUTERNAME

        Timestamp = (Get-Date).ToString('o')

        OperatingSystem = (
            Get-CimInstance Win32_OperatingSystem
        ).Caption

        Firewall = @(
            Get-NetFirewallProfile |
            Select-Object Name, Enabled,
                DefaultInboundAction, DefaultOutboundAction
        )

        SMB = Get-SmbServerConfiguration |
            Select-Object `
                EnableSMB1Protocol,
                RequireSecuritySignature

        Defender = Get-MpComputerStatus |
            Select-Object `
                AMServiceEnabled,
                AntivirusEnabled,
                RealTimeProtectionEnabled,
                AntivirusSignatureLastUpdated

        AuditPolicy = (
            & auditpol.exe /get /category:* |
            Out-String
        )

        SecurityLog = Get-WinEvent -ListLog Security |
            Select-Object `
                LogName,
                MaximumSizeInBytes,
                RecordCount,
                LogMode
    }

    New-Item `
        -Path $Config.ReportDirectory `
        -ItemType Directory `
        -Force | Out-Null

    $Result |
        ConvertTo-Json -Depth 8 |
        Set-Content `
            (Join-Path $Config.ReportDirectory 'PCI-Host-Verification.json') `
            -Encoding UTF8

    $Result
}

# ============================================================
# MAIN EXECUTION
# ============================================================

if ($Action -eq 'HostAudit') {
    Set-PCIHostAudit
    return
}

if ($Action -eq 'VerifyHost') {
    Test-PCIHost
    return
}

Initialize-PCI

$Definitions = Get-PCIDefinitions

# ============================================================
# REPORT
# ============================================================

if ($Action -eq 'Report') {

    Export-PCIReports `
        -Definitions $Definitions `
        -Path $Config.ReportDirectory

    return
}

# ============================================================
# UNLINK ALL PCI GPOS FROM ALL TARGET OUs
# ============================================================

if ($Action -eq 'Unlink') {

    foreach ($Suffix in $Definitions.Keys) {

        $Name = "$($Config.Prefix)-$Suffix"

        $GPO = Get-GPO `
            -Name $Name `
            -Domain $Domain.DNSRoot `
            -ErrorAction SilentlyContinue

        if ($GPO) {

            Set-PCIAllLinks `
                -GPO $GPO `
                -Enabled $false
        }
    }

    Write-PCI 'All PCI GPO links removed from TargetOUs.'
    return
}

# ============================================================
# ROLLBACK
# RESTORES EXISTING GPO CONTENTS AND SAVED LINK STATES
# ============================================================

if ($Action -eq 'Rollback') {

    if (-not $RollbackDirectory -or
        -not (Test-Path $RollbackDirectory)) {

        throw 'Valid RollbackDirectory is required.'
    }

    $ManifestFile = Join-Path $RollbackDirectory 'Manifest.csv'
    $LinksFile = Join-Path $RollbackDirectory 'PreChange-Links.csv'

    if (-not (Test-Path $ManifestFile)) {
        throw 'Rollback manifest not found.'
    }

    if (-not (Test-Path $LinksFile)) {
        throw 'Pre-change link snapshot not found.'
    }

    $Manifest = @(Import-Csv $ManifestFile)
    $SavedLinks = @(Import-Csv $LinksFile)

    foreach ($Item in $Manifest) {

        if ($Item.Existed -eq 'True' -and $Item.BackupId) {

            Restore-GPO `
                -BackupId ([guid]$Item.BackupId) `
                -Path $RollbackDirectory `
                -Domain $Domain.DNSRoot `
                -ErrorAction Stop | Out-Null

            Write-PCI "Restored GPO contents: $($Item.Name)"
        }
    }

    foreach ($Link in $SavedLinks) {

        $GPO = Get-GPO `
            -Name $Link.GPO `
            -Domain $Domain.DNSRoot `
            -ErrorAction SilentlyContinue

        if (-not $GPO) {
            continue
        }

        $Current = @(
            (Get-GPInheritance `
                -Target $Link.OU `
                -Domain $Domain.DNSRoot).GpoLinks |
            Where-Object { $_.GpoId -eq $GPO.Id }
        )

        if ($Link.Existed -eq 'True') {

            $EnabledValue = if ($Link.Enabled -eq 'True') {
                'Yes'
            } else {
                'No'
            }

            $EnforcedValue = if ($Link.Enforced -eq 'True') {
                'Yes'
            } else {
                'No'
            }

            if ($Current.Count -eq 0) {

                New-GPLink `
                    -Guid $GPO.Id `
                    -Target $Link.OU `
                    -Domain $Domain.DNSRoot `
                    -LinkEnabled $EnabledValue `
                    -Enforced $EnforcedValue `
                    -ErrorAction Stop | Out-Null
            }
            else {

                Set-GPLink `
                    -Guid $GPO.Id `
                    -Target $Link.OU `
                    -Domain $Domain.DNSRoot `
                    -LinkEnabled $EnabledValue `
                    -Enforced $EnforcedValue `
                    -ErrorAction Stop | Out-Null
            }
        }
        elseif ($Current.Count -gt 0) {

            Remove-GPLink `
                -Guid $GPO.Id `
                -Target $Link.OU `
                -Domain $Domain.DNSRoot `
                -Confirm:$false `
                -ErrorAction Stop | Out-Null
        }
    }

    Write-PCI 'Rollback completed.'
    return
}

# ============================================================
# APPLY - CREATE / UPDATE GPOS
# ============================================================

$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

$RunDirectory = Join-Path `
    $Config.ReportDirectory $Stamp

New-Item `
    -Path $RunDirectory `
    -ItemType Directory `
    -Force | Out-Null

$Manifest = @()
$Summary = @()
$PreChangeLinks = @()

# ------------------------------------------------------------
# BACK UP ALL EXISTING GPOS BEFORE MODIFICATIONS
# ------------------------------------------------------------

foreach ($Suffix in $Definitions.Keys) {

    $Name = "$($Config.Prefix)-$Suffix"

    $GPO = Get-GPO `
        -Name $Name `
        -Domain $Domain.DNSRoot `
        -ErrorAction SilentlyContinue

    $Existed = ($null -ne $GPO)
    $BackupId = ''

    if ($Existed) {

        $Backup = Backup-GPO `
            -Guid $GPO.Id `
            -Path $RunDirectory `
            -Domain $Domain.DNSRoot `
            -Comment "PCI pre-change backup $Stamp" `
            -ErrorAction Stop

        $BackupId = [string]$Backup.Id

        Write-PCI "Backed up: $Name"
    }

    $Manifest += [pscustomobject]@{
        Name = $Name
        Existed = $Existed
        BackupId = $BackupId
    }

    if ($Existed) {

        $PreChangeLinks += @(
            Get-PCILinkSnapshot `
                -GpoName $Name `
                -GpoId $GPO.Id
        )
    }
    else {

        foreach ($OU in $TargetOUs) {

            $PreChangeLinks += [pscustomobject]@{
                GPO = $Name
                OU = $OU
                Existed = $false
                Enabled = $false
                Enforced = $false
            }
        }
    }
}

$Manifest |
    Export-Csv `
        (Join-Path $RunDirectory 'Manifest.csv') `
        -NoTypeInformation `
        -Encoding UTF8

$PreChangeLinks |
    Export-Csv `
        (Join-Path $RunDirectory 'PreChange-Links.csv') `
        -NoTypeInformation `
        -Encoding UTF8

# ------------------------------------------------------------
# CONFIGURE ALL FIVE PCI GPOS
# ------------------------------------------------------------

foreach ($Suffix in $Definitions.Keys) {

    $Name = "$($Config.Prefix)-$Suffix"

    $GPO = Get-GPO `
        -Name $Name `
        -Domain $Domain.DNSRoot `
        -ErrorAction SilentlyContinue

    if (-not $GPO) {

        $GPO = New-GPO `
            -Name $Name `
            -Domain $Domain.DNSRoot `
            -Comment 'PCI DSS v4.0.1 Windows Server 2025' `
            -ErrorAction Stop

        Write-PCI "Created GPO: $Name"
    }

    foreach ($Entry in $Definitions[$Suffix]) {

        $Key, $ValueName, $Type, $Value = $Entry

        Set-GPRegistryValue `
            -Guid $GPO.Id `
            -Domain $Domain.DNSRoot `
            -Key $Key `
            -ValueName $ValueName `
            -Type $Type `
            -Value $Value `
            -ErrorAction Stop | Out-Null
    }

    if ($LinkGPOs) {

        Set-PCIAllLinks `
            -GPO $GPO `
            -Enabled $true
    }

    $Summary += [pscustomobject]@{

        GPO = $Name

        GpoId = [string]$GPO.Id

        Settings = $Definitions[$Suffix].Count

        LinkRequested = [bool]$LinkGPOs

        TargetOUs = $TargetOUs -join ';'
    }

    Write-PCI "Configured GPO: $Name"
}

# ============================================================
# EXPORT EVIDENCE
# ============================================================

$Summary |
    Export-Csv `
        (Join-Path $RunDirectory 'GPO-Summary.csv') `
        -NoTypeInformation `
        -Encoding UTF8

Export-PCIReports `
    -Definitions $Definitions `
    -Path $RunDirectory

# Output structured results for Ansible
$Summary

Write-PCI 'PCI DSS GPO configuration completed.'
Write-PCI "Domain: $($Domain.DNSRoot)"
Write-PCI "Target OUs: $($TargetOUs -join '; ')"
Write-PCI "Reports: $RunDirectory"