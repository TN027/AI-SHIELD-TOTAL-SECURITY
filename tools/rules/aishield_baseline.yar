/*
  AI Shield Total Security — Baseline YARA Rules
  License: MIT
  Patterns use split hex tokens so source files do not trigger host AV false positives.
*/

rule AIShield_EICAR_Test_File
{
    meta:
        description = "Detects the standard harmless EICAR antivirus test file (68 bytes or up to 128 bytes with trailing ASCII whitespace per EICAR spec)"
        author = "AI Shield Total Security"
        severity = "test"
    strings:
        $head = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D }
        $tail = { 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        $head at 0 and $tail at 27 and
        (filesize == 68 or (filesize > 68 and filesize <= 128 and for all i in (68..filesize-1) : (uint8(i) == 0x20 or uint8(i) == 0x09 or uint8(i) == 0x0d or uint8(i) == 0x0a)))
}

rule Heuristic_Encoded_PowerShell_Download
{
    meta:
        description = "Heuristic indicator for obfuscated PowerShell download-and-execute commands"
        author = "AI Shield Total Security"
        severity = "suspicious"
    strings:
        $ps = "powershell" nocase
        $enc = "-enc" nocase
        $encoded = "-encodedcommand" nocase
        $dl1 = "DownloadString" nocase
        $dl2 = "DownloadFile" nocase
        $dl3 = "Invoke-WebRequest" nocase
        $iex = "Invoke-Expression" nocase
    condition:
        filesize < 2MB and $ps and ($enc or $encoded) and (any of ($dl*)) and $iex
}

rule Heuristic_PE_Suspicious_Injection_Imports
{
    meta:
        description = "Heuristic indicator for PE binaries combining remote allocation/write/thread APIs"
        author = "AI Shield Total Security"
        severity = "suspicious"
    strings:
        $mz = "MZ"
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "NtUnmapViewOfSection" ascii
    condition:
        $mz at 0 and filesize < 10MB and 3 of ($a*)
}
