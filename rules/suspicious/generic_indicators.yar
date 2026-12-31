rule Suspicious_Linux_Reverse_Shell
{
    meta:
        description = "Detects common interactive reverse shell command patterns"
        family = "shell"
        severity = "high"

    strings:
        $bash_tcp = "/dev/tcp/" ascii
        $bash_i = "bash -i" ascii
        $sh_i = "/bin/sh -i" ascii
        $nc_e = "nc -e /bin/" ascii
        $mkfifo = "mkfifo /tmp/" ascii

    condition:
        ($bash_tcp and ($bash_i or $sh_i)) or $nc_e or ($mkfifo and $sh_i)
}

rule Suspicious_Process_Injection_APIs
{
    meta:
        description = "Detects classic remote process injection API string triad"
        family = "injection"
        severity = "medium"

    strings:
        $alloc = "VirtualAllocEx" ascii
        $write = "WriteProcessMemory" ascii
        $thread = "CreateRemoteThread" ascii

    condition:
        all of them
}
