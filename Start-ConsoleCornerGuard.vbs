Option Explicit

Dim fso, shell, scriptDir, psScript, cmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
psScript = scriptDir & "\Set-ConsoleCornerPosition.ps1"

If fso.FileExists(psScript) Then
    cmd = "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File """ & psScript & """ -Corner TopRight -MoveExisting -Watch"
    shell.Run cmd, 0, False
End If
