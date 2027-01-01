rule Ransomware_ShadowCopy_Deletion_Command
{
    meta:
        description = "Detects explicit Windows volume shadow copy or backup destruction commands used by ransomware"
        family = "ransomware"
        severity = "critical"
        author = "Aegis EDR Community"

    strings:
        $vss1 = "vssadmin delete shadows /all" ascii wide nocase
        $vss2 = "vssadmin.exe delete shadows /all" ascii wide nocase
        $wmic = "wmic shadowcopy delete" ascii wide nocase
        $wbadmin = "wbadmin delete catalog -quiet" ascii wide nocase
        $bcd_rec = "bcdedit /set {default} recoveryenabled no" ascii wide nocase
        $bcd_ign = "bcdedit /set {default} bootstatuspolicy ignoreallfailures" ascii wide nocase

    condition:
        filesize < 10MB and (
            $vss1 or $vss2 or $wmic or $wbadmin or ($bcd_rec and $bcd_ign)
        )
}

rule Ransomware_Ransom_Note_Generic
{
    meta:
        description = "Detects high-confidence ransomware extortion note phrasing"
        family = "ransomware"
        severity = "high"
        author = "Aegis EDR Community"

    strings:
        $enc1 = "all your files have been encrypted" ascii wide nocase
        $enc2 = "your personal files are encrypted" ascii wide nocase
        $enc3 = "your network has been encrypted" ascii wide nocase
        $pay1 = "bitcoin" ascii wide nocase
        $pay2 = "monero" ascii wide nocase
        $pay3 = ".onion" ascii wide nocase
        $pay4 = "tor browser" ascii wide nocase
        $key1 = "decryption key" ascii wide nocase
        $key2 = "decryptor" ascii wide nocase
        $key3 = "do not rename" ascii wide nocase

    condition:
        filesize < 256KB and (any of ($enc*)) and (any of ($pay*)) and (any of ($key*))
}
