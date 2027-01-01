rule Trojan_ReverseShell_MultiLang
{
    meta:
        description = "Detects multi-language interactive reverse shells (Python, Perl, Ruby, PowerShell, Ncat)"
        family = "trojan"
        severity = "critical"
        author = "Aegis EDR Community"

    strings:
        // Python reverse shell
        $py_sock = "socket.socket(" ascii
        $py_dup = "os.dup2(" ascii
        $py_sh = "/bin/sh" ascii
        $py_sub = "subprocess.call" ascii

        // Perl reverse shell
        $pl_sock = "use Socket;" ascii
        $pl_in = "open(STDIN,\">&S\")" ascii

        // Ruby reverse shell
        $rb_sock = "TCPSocket.open(" ascii
        $rb_exec = "exec sprintf(\"/bin/sh" ascii

        // PowerShell reverse shell
        $ps_tcp = "System.Net.Sockets.TCPClient" ascii wide nocase
        $ps_stream = ".GetStream()" ascii wide nocase
        $ps_iex = "iex " ascii wide nocase

        // Ncat shell execution
        $ncat = "ncat -e /bin/" ascii

    condition:
        filesize < 2MB and (
            ($py_sock and $py_dup and $py_sh and $py_sub) or
            ($pl_sock and $pl_in) or
            ($rb_sock and $rb_exec) or
            ($ps_tcp and $ps_stream and $ps_iex) or
            $ncat
        )
}

rule Trojan_Linux_Memfd_Fileless_Loader
{
    meta:
        description = "Detects Linux fileless loaders creating anonymous memfd descriptors and executing from /proc/self/fd"
        family = "trojan"
        severity = "high"
        author = "Aegis EDR Community"

    strings:
        $memfd = "memfd_create" ascii
        $procfd = "/proc/self/fd/" ascii
        $exec1 = "execve" ascii
        $exec2 = "execv(" ascii
        $exec3 = "fexecve" ascii
        $exec4 = "os.execv" ascii

    condition:
        filesize < 5MB and $memfd and $procfd and (any of ($exec*))
}
