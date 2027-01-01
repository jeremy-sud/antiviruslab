rule Webshell_PHP_Eval_Request_Execution
{
    meta:
        description = "Detects PHP webshells executing attacker-controlled HTTP request parameters directly"
        family = "webshell"
        severity = "critical"
        author = "Aegis EDR Community"

    strings:
        $php = "<?php" ascii nocase
        $php_short = "<?=" ascii
        $e1 = "eval($_POST[" ascii nocase
        $e2 = "eval($_GET[" ascii nocase
        $e3 = "eval($_REQUEST[" ascii nocase
        $e4 = "eval(base64_decode($_" ascii nocase
        $e5 = "system($_GET[" ascii nocase
        $e6 = "system($_POST[" ascii nocase
        $e7 = "passthru($_REQUEST[" ascii nocase
        $e8 = "shell_exec($_POST[" ascii nocase
        $e9 = "shell_exec($_GET[" ascii nocase
        $e10 = "assert($_POST[" ascii nocase

    condition:
        filesize < 2MB and ($php or $php_short) and (any of ($e*))
}

rule Webshell_JSP_Runtime_Exec
{
    meta:
        description = "Detects JSP webshells spawning OS commands directly from HTTP request parameters"
        family = "webshell"
        severity = "critical"
        author = "Aegis EDR Community"

    strings:
        $jsp = "<%" ascii
        $rt = "Runtime.getRuntime().exec(" ascii
        $pb = "new ProcessBuilder(" ascii
        $req = "request.getParameter(" ascii

    condition:
        filesize < 2MB and $jsp and $req and ($rt or $pb)
}

rule Webshell_ASPX_Process_Start
{
    meta:
        description = "Detects ASPX webshells launching cmd or PowerShell from HTTP request data"
        family = "webshell"
        severity = "critical"
        author = "Aegis EDR Community"

    strings:
        $aspx = "<%@ Page" ascii nocase
        $proc1 = "ProcessStartInfo" ascii
        $proc2 = "Process.Start(" ascii
        $req1 = "Request[" ascii
        $req2 = "Request.Form[" ascii
        $req3 = "Request.QueryString[" ascii
        $shell1 = "cmd.exe" ascii nocase
        $shell2 = "powershell" ascii nocase

    condition:
        filesize < 2MB and $aspx and (any of ($proc*)) and (any of ($req*)) and (any of ($shell*))
}
