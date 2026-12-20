' Windows Server 2003's settle step (winiso.rs), run by cscript with the new Administrator
' password as its argument: the subset of SETTLE_PS1 that applies without PowerShell (the
' password, autologon off, the answer file's secrets, disk and service timeouts). Exit 2:
' the first logon did not finish; 1: a step failed. Either reason goes to C:\vk\settle.log.
Option Explicit
Const LOG = "C:\vk\settle.log"
Dim fso, sh, wmi, u, admin, acct, wl, inf, text, line, kept, password
' Every step checks Err itself: cscript's exit code after an unhandled error is not
' reliable.
On Error Resume Next
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")
Check "starting the script host's objects"
If WScript.Arguments.Count <> 1 Then Fail "usage: settle.vbs <password>", 1
password = WScript.Arguments(0)
If Not fso.FileExists("C:\vk\install-done.txt") Then
  Fail "the first logon did not finish (no C:\vk\install-done.txt)", 2
End If
' The built-in Administrator by its well-known RID, 500: localized Windows names it
' otherwise.
Set wmi = GetObject("winmgmts:\\.\root\cimv2")
Check "opening WMI"
For Each u In wmi.ExecQuery( _
    "SELECT Name, SID FROM Win32_UserAccount WHERE LocalAccount = TRUE")
  If Left(u.SID, 9) = "S-1-5-21-" And Right(u.SID, 4) = "-500" Then admin = u.Name
Next
Check "listing the local accounts"
If admin = "" Then Fail "no built-in Administrator (RID 500)", 1
' Through ADSI: net user asks to confirm a password over 14 characters on this Windows.
Set acct = GetObject("WinNT://./" & admin & ",user")
Check "opening the account " & admin
acct.SetPassword password
Check "setting the password of " & admin
wl = "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\"
sh.RegWrite wl & "AutoAdminLogon", "0", "REG_SZ"
Check "turning autologon off"
' Absent when autologon kept no password: nothing to delete then.
sh.RegDelete wl & "DefaultPassword"
Err.Clear
If fso.FileExists("C:\vk\qemu-ga-x86.msi") Then
  fso.DeleteFile "C:\vk\qemu-ga-x86.msi", True
End If
Check "deleting the qemu-ga installer"
' Setup keeps its answer file as $winnt$.inf, which Windows still reads (its source path):
' only the install password and any product key go.
inf = sh.ExpandEnvironmentStrings("%SystemRoot%\system32\$winnt$.inf")
If fso.FileExists(inf) Then
  text = fso.OpenTextFile(inf, 1).ReadAll
  Check "reading " & inf
  kept = ""
  For Each line In Split(text, vbCrLf)
    If Not Secret(line) Then kept = kept & line & vbCrLf
  Next
  fso.OpenTextFile(inf, 2).Write kept
  Check "rewriting " & inf
End If
' Disk writes on a loaded host may take long: wait as long as a VM disk may take, 255 s.
sh.RegWrite "HKLM\SYSTEM\CurrentControlSet\Services\Disk\TimeOutValue", 255, "REG_DWORD"
Check "setting the disk timeout"
sh.RegWrite "HKLM\SYSTEM\CurrentControlSet\Control\ServicesPipeTimeout", 120000, _
  "REG_DWORD"
Check "setting the service timeout"
WScript.Quit 0

' Whether the answer file's `line` holds the install password or the product key.
Function Secret(line)
  Dim key
  key = LCase(LTrim(line))
  Secret = Left(key, 13) = "adminpassword" Or Left(key, 10) = "productkey" _
    Or Left(key, 9) = "productid"
End Function

' Stop with exit code 1 if the last step (`what`) raised an error.
Sub Check(what)
  If Err.Number <> 0 Then
    Fail what & " failed: " & Err.Description & " (" & Hex(Err.Number) & ")", 1
  End If
End Sub

' Write `why` to LOG, for the host to read back, and exit with `code`.
Sub Fail(why, code)
  ' Resume Next does not reach into a Sub: without it, an error here (no fso, the log
  ' locked) resumes the caller past its Quit.
  On Error Resume Next
  WScript.Echo why
  fso.CreateTextFile(LOG, True).WriteLine why
  WScript.Quit code
End Sub
