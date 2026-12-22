; Dedicated NSIS installer script for 32-bit Windows (windows/386).
; Wails v2's built-in -nsis generator only emits amd64/arm64 templates and checks
; IsNativeAMD64/IsNativeARM64, so this script handles 32-bit Program Files, 32-bit
; registry view, WebView2 detection, and bundling the x86 wintun.dll driver.

Unicode true

!include "MUI2.nsh"
!include "WinVer.nsh"
!include "FileFunc.nsh"

!ifndef INFO_PRODUCTNAME
    !define INFO_PRODUCTNAME "GoTunnel"
!endif
!ifndef INFO_COMPANYNAME
    !define INFO_COMPANYNAME "GoTunnel"
!endif
!ifndef ARG_VERSION
    !define ARG_VERSION "0.1.0"
!endif
!ifndef ARG_VI_VERSION
    !define ARG_VI_VERSION "0.1.0.0"
!endif
!ifndef PRODUCT_EXECUTABLE
    !define PRODUCT_EXECUTABLE "GoTunnel.exe"
!endif
!ifndef ARG_OUT
    !define ARG_OUT "GoTunnel-windows-386-setup.exe"
!endif

!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${INFO_COMPANYNAME}${INFO_PRODUCTNAME}"
!define WEBVIEW2_CLIENT_KEY "SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
!define WEBVIEW2_WOW64_KEY  "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

Name "${INFO_PRODUCTNAME}"
OutFile "${ARG_OUT}"
InstallDir "$PROGRAMFILES32\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}"
RequestExecutionLevel admin
ShowInstDetails show
ManifestDPIAware true

VIProductVersion "${ARG_VI_VERSION}"
VIFileVersion    "${ARG_VI_VERSION}"
VIAddVersionKey "CompanyName"     "${INFO_COMPANYNAME}"
VIAddVersionKey "FileDescription" "${INFO_PRODUCTNAME} Installer (x86)"
VIAddVersionKey "ProductVersion"  "${ARG_VERSION}"
VIAddVersionKey "FileVersion"     "${ARG_VERSION}"
VIAddVersionKey "ProductName"     "${INFO_PRODUCTNAME}"

!ifdef ARG_ICON
    !define MUI_ICON "${ARG_ICON}"
    !define MUI_UNICON "${ARG_ICON}"
!endif
!define MUI_FINISHPAGE_NOAUTOCLOSE
!define MUI_ABORTWARNING

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function .onInit
    ${IfNot} ${AtLeastWin10}
        IfSilent 0 +3
            SetErrorLevel 64
            Abort
        MessageBox MB_OK "This product is only supported on Windows 10 (Server 2016) and later."
        Quit
    ${EndIf}
FunctionEnd

Section
    SetShellVarContext all
    SetRegView 32

    ; Check native 32-bit registry key first, then WOW6432Node when run on 64-bit Windows.
    ReadRegStr $0 HKLM "${WEBVIEW2_CLIENT_KEY}" "pv"
    ${If} $0 == ""
        ReadRegStr $0 HKLM "${WEBVIEW2_WOW64_KEY}" "pv"
    ${EndIf}
!ifdef ARG_WEBVIEW2_SETUP
    ${If} $0 == ""
        DetailPrint "Installing: WebView2 Runtime"
        InitPluginsDir
        CreateDirectory "$PLUGINSDIR\webview2bootstrapper"
        SetOutPath "$PLUGINSDIR\webview2bootstrapper"
        File "/oname=MicrosoftEdgeWebview2Setup.exe" "${ARG_WEBVIEW2_SETUP}"
        ExecWait '"$PLUGINSDIR\webview2bootstrapper\MicrosoftEdgeWebview2Setup.exe" /silent /install'
    ${EndIf}
!endif

    SetOutPath "$INSTDIR"
    File "/oname=${PRODUCT_EXECUTABLE}" "${ARG_BINARY}"
!ifdef ARG_WINTUN
    File "/oname=wintun.dll" "${ARG_WINTUN}"
!endif

    CreateShortcut "$SMPROGRAMS\${INFO_PRODUCTNAME}.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}"
    CreateShortcut "$DESKTOP\${INFO_PRODUCTNAME}.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}"

    WriteUninstaller "$INSTDIR\uninstall.exe"
    WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "${INFO_COMPANYNAME}"
    WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${INFO_PRODUCTNAME}"
    WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${ARG_VERSION}"
    WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${PRODUCT_EXECUTABLE}"
    WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" "$\"$INSTDIR\uninstall.exe$\""
    WriteRegStr HKLM "${UNINST_KEY}" "QuietUninstallString" "$\"$INSTDIR\uninstall.exe$\" /S"

    ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
    IntFmt $0 "0x%08X" $0
    WriteRegDWORD HKLM "${UNINST_KEY}" "EstimatedSize" "$0"
SectionEnd

Section "uninstall"
    SetShellVarContext all
    SetRegView 32

    RMDir /r "$APPDATA\${PRODUCT_EXECUTABLE}"
    RMDir /r "$INSTDIR"

    Delete "$SMPROGRAMS\${INFO_PRODUCTNAME}.lnk"
    Delete "$DESKTOP\${INFO_PRODUCTNAME}.lnk"
    DeleteRegKey HKLM "${UNINST_KEY}"
SectionEnd
