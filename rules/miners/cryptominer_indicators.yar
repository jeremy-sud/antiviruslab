rule Cryptominer_Stratum_Config_Or_Payload
{
    meta:
        description = "Detects unauthorized cryptocurrency mining configurations or payloads using Stratum protocol"
        family = "cryptominer"
        severity = "high"
        author = "Aegis EDR Community"

    strings:
        $s1 = "stratum+tcp://" ascii wide nocase
        $s2 = "stratum+ssl://" ascii wide nocase
        $m1 = "mining.subscribe" ascii wide nocase
        $m2 = "mining.authorize" ascii wide nocase
        $m3 = "randomx" ascii wide nocase
        $m4 = "cryptonight" ascii wide nocase
        $m5 = "donate-level" ascii wide nocase
        $m6 = "\"rx/0\"" ascii wide nocase

    condition:
        filesize < 20MB and (any of ($s*)) and (any of ($m*))
}

rule Cryptominer_XMRig_CLI_Invocation
{
    meta:
        description = "Detects XMRig miner command-line invocations targeting Stratum pools"
        family = "cryptominer"
        severity = "high"
        author = "Aegis EDR Community"

    strings:
        $bin = "xmrig" ascii wide nocase
        $pool1 = "-o stratum+" ascii wide nocase
        $pool2 = "--url=stratum+" ascii wide nocase
        $opt1 = "--donate-level" ascii wide nocase
        $opt2 = "--coin" ascii wide nocase
        $opt3 = "-a rx/0" ascii wide nocase
        $opt4 = "--background" ascii wide nocase

    condition:
        filesize < 2MB and $bin and (any of ($pool*)) and (any of ($opt*))
}
