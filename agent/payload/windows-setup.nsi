; SocBlitz Agent setup for Windows — installs the (rebranded) agent MSI and the
; SocBlitz Forensics endpoint service in one pass.
;
; Templated by lib/build-msi.sh: @SOCBLITZ_NAME@ @SOCBLITZ_VENDOR@ @SOCBLITZ_URL@ @VERSION@
; and @HAS32@ (whether a 32-bit forensics client was bundled) are substituted
; before makensis runs.
;
; Silent install, for GPO / Intune / RMM:
;     socblitz-agent-...-setup.exe /S /MANAGER=10.0.0.1 /GROUP=windows-servers
; Anything passed as /MANAGER, /GROUP, /AGENTNAME or /REGPASS is handed to the
; MSI as the usual WAZUH_* properties; the agent side is stock Wazuh
; behaviour, we only pass it through.

Unicode true
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!include "x64.nsh"
!include "FileFunc.nsh"

Name "@SOCBLITZ_NAME@"
BrandingText "@SOCBLITZ_VENDOR@"
OutFile "@OUTFILE@"
InstallDir "$PROGRAMFILES64\SocBlitz\Forensics"
RequestExecutionLevel admin

VIProductVersion "@VERSION@"
VIAddVersionKey "ProductName"     "@SOCBLITZ_NAME@"
VIAddVersionKey "CompanyName"     "@SOCBLITZ_VENDOR@"
VIAddVersionKey "LegalCopyright"  "@SOCBLITZ_VENDOR@"
VIAddVersionKey "FileDescription" "@SOCBLITZ_NAME@ installer"
VIAddVersionKey "FileVersion"     "@VERSION@"
VIAddVersionKey "ProductVersion"  "@VERSION@"

!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Var Manager
Var AgentGroup
Var AgentName
Var RegPass
Var MsiArgs

; Reads /NAME=value from the command line into $0 ("" when absent).
!macro GetOpt switch var
  ${GetOptions} $R9 "${switch}=" $0
  StrCpy ${var} $0
!macroend

Section "SocBlitz Agent"
    SetOutPath "$TEMP\socblitz-agent-setup"
    File "agent.msi"
    File "forensics.config.yaml"
    File "socblitz-forensics-amd64.exe"
!if @HAS32@ = 1
    File "socblitz-forensics-386.exe"
!endif

    ; ---- command line -> MSI properties ----------------------------------
    ${GetParameters} $R9
    !insertmacro GetOpt "/MANAGER"   $Manager
    !insertmacro GetOpt "/GROUP"     $AgentGroup
    !insertmacro GetOpt "/AGENTNAME" $AgentName
    !insertmacro GetOpt "/REGPASS"   $RegPass

    StrCpy $MsiArgs ""
    StrCmp $Manager    "" +2 0
      StrCpy $MsiArgs '$MsiArgs WAZUH_MANAGER="$Manager"'
    StrCmp $AgentGroup "" +2 0
      StrCpy $MsiArgs '$MsiArgs WAZUH_AGENT_GROUP="$AgentGroup"'
    StrCmp $AgentName  "" +2 0
      StrCpy $MsiArgs '$MsiArgs WAZUH_AGENT_NAME="$AgentName"'
    StrCmp $RegPass    "" +2 0
      StrCpy $MsiArgs '$MsiArgs WAZUH_REGISTRATION_PASSWORD="$RegPass"'

    DetailPrint "Installing the @SOCBLITZ_NAME@ service..."
    nsExec::ExecToLog '"$SYSDIR\msiexec.exe" /i "$TEMP\socblitz-agent-setup\agent.msi" /qn /norestart $MsiArgs'
    Pop $0
    ${If} $0 != 0
    ${AndIf} $0 != 3010          ; 3010 = success, reboot requested
        DetailPrint "Agent installation failed (msiexec returned $0)."
        SetErrorLevel $0
        Abort "The @SOCBLITZ_NAME@ installation failed (code $0)."
    ${EndIf}

    ; ---- forensics service ------------------------------------------------
    ; Installed after the agent and never fatal: a host with the agent and no
    ; forensics is still a monitored host, and failing the whole install here
    ; would be the wrong trade.
    DetailPrint "Installing the SocBlitz Forensics service..."
    CreateDirectory "$INSTDIR"
    StrCpy $1 "1"
    ${If} ${RunningX64}
        CopyFiles /SILENT "$TEMP\socblitz-agent-setup\socblitz-forensics-amd64.exe" "$INSTDIR\socblitz-forensics.exe"
    ${Else}
!if @HAS32@ = 1
        CopyFiles /SILENT "$TEMP\socblitz-agent-setup\socblitz-forensics-386.exe" "$INSTDIR\socblitz-forensics.exe"
!else
        DetailPrint "No 32-bit forensics client in this build; skipping."
        StrCpy $1 "0"
!endif
    ${EndIf}
    ${If} $1 == "1"
        CopyFiles /SILENT "$TEMP\socblitz-agent-setup\forensics.config.yaml" "$INSTDIR\forensics.config.yaml"
        ; The client's own installer registers the Windows service and starts it.
        nsExec::ExecToLog '"$INSTDIR\socblitz-forensics.exe" --config "$INSTDIR\forensics.config.yaml" service install'
        Pop $0
        ${If} $0 != 0
            DetailPrint "Forensics service could not be installed (code $0); the agent is unaffected."
        ${EndIf}
    ${EndIf}

    WriteRegStr HKLM "Software\@SOCBLITZ_VENDOR@\Agent" "Version" "@VERSION@"
    WriteRegStr HKLM "Software\@SOCBLITZ_VENDOR@\Agent" "ForensicsPath" "$INSTDIR"
    RMDir /r "$TEMP\socblitz-agent-setup"
SectionEnd
