rule EICAR_Standard_Test_File
{
    meta:
        description = "Standard EICAR Anti-Malware Test File"
        family = "test"
        severity = "critical"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii

    condition:
        $eicar
}
