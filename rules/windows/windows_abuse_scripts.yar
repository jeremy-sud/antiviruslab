rule Windows_Defender_Tampering_Script
{
    meta:
        description = "Detects PowerShell commands attempting to disable real-time antivirus or add root-drive exclusions"
        family = "defense_evasion"
        severity = "critical"
        author = "Aegis EDR Community"

    strings:
        $mp1 = "Set-MpPreference -DisableRealtimeMonitoring $true" ascii wide nocase
        $mp2 = "Set-MpPreference -DisableBehaviorMonitoring $true" ascii wide nocase
        $mp3 = "Set-MpPreference -DisableIOAVProtection $true" ascii wide nocase
        $mp4 = "Add-MpPreference -ExclusionPath 'C:\\'" ascii wide nocase
        $mp5 = "Add-MpPreference -ExclusionPath \"C:\\\"" ascii wide nocase
        $mp6 = "Add-MpPreference -ExclusionPath C:\\" ascii wide nocase

    condition:
        filesize < 2MB and any of them
}

rule Windows_AMSI_Bypass_Patch
{
    meta:
        description = "Detects explicit PowerShell reflection or memory-patching AMSI bypass payloads"
        family = "defense_evasion"
        severity = "critical"
        author = "Aegis EDR Community"

    strings:
        $refl1 = "AmsiUtils" ascii wide nocase
        $refl2 = "amsiInitFailed" ascii wide nocase
        $refl3 = "SetValue($null,$true)" ascii wide nocase
        $refl4 = "SetValue($null, $true)" ascii wide nocase
        $patch1 = "AmsiScanBuffer" ascii wide nocase
        $patch2 = "VirtualProtect" ascii wide nocase
        $patch3 = "0xB8, 0x57, 0x00, 0x07, 0x80" ascii wide nocase

    condition:
        filesize < 2MB and (
            ($refl1 and $refl2 and ($refl3 or $refl4)) or
            ($patch1 and $patch2 and $patch3)
        )
}

rule Windows_LOLBin_Download_Exec
{
    meta:
        description = "Detects Living-off-the-Land Windows binaries abused to fetch and execute remote payloads"
        family = "trojan"
        severity = "high"
        author = "Aegis EDR Community"

    strings:
        $l1 = "certutil -urlcache -split -f http" ascii wide nocase
        $l2 = "certutil.exe -urlcache -split -f http" ascii wide nocase
        $l3 = "regsvr32 /s /n /u /i:http" ascii wide nocase
        $l4 = "regsvr32.exe /s /n /u /i:http" ascii wide nocase
        $l5 = "mshta http://" ascii wide nocase
        $l6 = "mshta https://" ascii wide nocase
        $l7 = "bitsadmin /transfer" ascii wide nocase
        $http = "http" ascii wide nocase

    condition:
        filesize < 2MB and (
            $l1 or $l2 or $l3 or $l4 or $l5 or $l6 or ($l7 and $http)
        )
}
