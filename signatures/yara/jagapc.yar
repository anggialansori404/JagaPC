/*
  JagaPC starter YARA rules — original rules for Indonesian
  flashdisk/download threats. severity meta: danger | caution.
  description meta is plain Indonesian shown to the user.
*/

rule JagaPC_Shortcut_Worm_Lnk
{
    meta:
        severity = "danger"
        description = "Shortcut virus: membuka program tersembunyi lewat wscript/cmd"
    strings:
        $magic = { 4C 00 00 00 01 14 02 00 }
        $a = "wscript" nocase ascii wide
        $b = "cmd.exe" nocase ascii wide
        $c = "attrib" nocase ascii wide
        $d = ".vbs" nocase ascii wide
        $e = "powershell" nocase ascii wide
    condition:
        $magic at 0 and 2 of ($a, $b, $c, $d, $e)
}

rule JagaPC_Autorun_Dropper
{
    meta:
        severity = "danger"
        description = "autorun.inf menjalankan program saat flashdisk dicolok"
    strings:
        $a = "[autorun]" nocase
        $b = "open=" nocase
        $c = "shellexecute=" nocase
        $d = "shell\\open\\command=" nocase
        $e = ".exe" nocase
        $f = ".vbs" nocase
        $g = ".bat" nocase
        $h = ".scr" nocase
    condition:
        $a and ($b or $c or $d) and ($e or $f or $g or $h)
}

rule JagaPC_Script_Dropper
{
    meta:
        severity = "danger"
        description = "Script mengunduh dan menjalankan program lain secara diam-diam"
    strings:
        $a = "DownloadString" nocase
        $b = "DownloadFile" nocase
        $c = "Invoke-Expression" nocase
        $d = "iex(" nocase
        $e = "-EncodedCommand" nocase
        $f = "FromBase64String" nocase
        $g = "WScript.Shell" nocase
        $h = "XMLHTTP" nocase
        $i = "ADODB.Stream" nocase
        $j = "Shell.Application" nocase
    condition:
        2 of ($a, $b, $c, $d, $e, $f) or
        (($g or $j) and ($h or $i) and ($b or $a))
}

rule JagaPC_PE_Process_Injection
{
    meta:
        severity = "caution"
        description = "Program punya pola menyuntik kode ke program lain — hati-hati"
    strings:
        $mz = { 4D 5A }
        $a = "VirtualAllocEx" ascii
        $b = "WriteProcessMemory" ascii
        $c = "CreateRemoteThread" ascii
        $d = "NtUnmapViewOfSection" ascii
        $e = "QueueUserAPC" ascii
    condition:
        $mz at 0 and 3 of ($a, $b, $c, $d, $e)
}

rule JagaPC_PE_Download_Execute
{
    meta:
        severity = "caution"
        description = "Program mengunduh file lalu menjalankannya — hati-hati"
    strings:
        $mz = { 4D 5A }
        $a = "URLDownloadToFile" ascii
        $b = "WinHttpOpen" ascii
        $c = "InternetOpenUrl" ascii
        $d = "ShellExecute" ascii
        $e = "CreateProcess" ascii
        $f = "WinExec" ascii
    condition:
        $mz at 0 and ($a or ($b and $c)) and ($d or $e or $f)
}
