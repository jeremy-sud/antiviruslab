rule Linux_Persistence_LD_Preload_Hijack
{
    meta:
        description = "Detects scripts attempting rootkit-style shared library hijacking via /etc/ld.so.preload"
        family = "persistence"
        severity = "high"
        author = "Aegis EDR Community"

    strings:
        $p1 = "> /etc/ld.so.preload" ascii
        $p2 = ">> /etc/ld.so.preload" ascii
        $p3 = "tee /etc/ld.so.preload" ascii
        $p4 = "tee -a /etc/ld.so.preload" ascii
        $p5 = "chmod +x" ascii
        $so = ".so" ascii

    condition:
        filesize < 2MB and (any of ($p1, $p2, $p3, $p4)) and ($so or $p5)
}

rule Linux_Persistence_SSH_AuthorizedKeys_Backdoor
{
    meta:
        description = "Detects covert scripts injecting unauthorized SSH public keys into authorized_keys"
        family = "persistence"
        severity = "high"
        author = "Aegis EDR Community"

    strings:
        $ak = ".ssh/authorized_keys" ascii
        $key1 = "ssh-rsa AAAA" ascii
        $key2 = "ssh-ed25519 AAAA" ascii
        $stealth1 = "chattr +i" ascii
        $stealth2 = ">/dev/null 2>&1" ascii
        $stealth3 = "curl -fsSL" ascii
        $stealth4 = "wget -qO-" ascii

    condition:
        filesize < 2MB and $ak and ($key1 or $key2) and (any of ($stealth*))
}

rule Linux_Persistence_Cron_Download_Exec
{
    meta:
        description = "Detects cron persistence entries downloading and piping remote payloads to a shell"
        family = "persistence"
        severity = "high"
        author = "Aegis EDR Community"

    strings:
        $cron1 = "crontab -" ascii
        $cron2 = "/etc/cron.d/" ascii
        $cron3 = "/var/spool/cron" ascii
        $dl1 = "curl " ascii
        $dl2 = "wget " ascii
        $ex1 = "| sh" ascii
        $ex2 = "| bash" ascii
        $ex3 = "|sh" ascii
        $ex4 = "|bash" ascii

    condition:
        filesize < 2MB and (any of ($cron*)) and (any of ($dl*)) and (any of ($ex*))
}
