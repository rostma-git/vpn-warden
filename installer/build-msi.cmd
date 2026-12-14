@echo off
rem Build VpnWarden.msi on the build VM. Usage: build-msi.cmd <version>
rem Expects the release binaries in C:\dev\msi\stage (vpnd, vpnctl, vpntui, vpnm-gui).
set VER=%1
if "%VER%"=="" set VER=0.1.0
set W=C:\dev\wix3
cd /d C:\dev\msi
"%W%\candle.exe" -nologo -arch x64 -ext "%W%\WixUtilExtension.dll" -dVersion=%VER% -dSrc=C:\dev\msi\stage -out vpnm.wixobj vpnm.wxs || exit /b 1
"%W%\light.exe" -nologo -sval -ext "%W%\WixUtilExtension.dll" -out VpnWarden-%VER%.msi vpnm.wixobj || exit /b 1
echo MSI_OK
