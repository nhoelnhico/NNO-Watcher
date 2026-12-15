@echo off
rem Builds bin\nno-watcher.exe with the Visual Studio C compiler (MSVC).
setlocal
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (echo Visual Studio with "Desktop development with C++" is required. & exit /b 1)
rem Pick the install that really has the C compiler (SSMS also registers as "Visual Studio").
set "VCVARS="
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -all -products * -property installationPath`) do (
  if exist "%%i\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%i\VC\Auxiliary\Build\vcvars64.bat"
)
if not defined VCVARS (echo Install the "Desktop development with C++" workload in Visual Studio. & exit /b 1)
set "PATH=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer;%PATH%"
call "%VCVARS%" >nul || exit /b 1

rem Output folder: bin, or the folder given as the first argument (handy while bin\nno-watcher.exe is running).
set "OUT=%~1"
if not defined OUT set "OUT=bin"
if not exist "%OUT%" mkdir "%OUT%"
cl /nologo /W4 /O2 /D_CRT_SECURE_NO_WARNINGS src\nno-watcher.c /Fo:"%OUT%\\" /Fe:"%OUT%\nno-watcher.exe" /link ws2_32.lib iphlpapi.lib || exit /b 1
cl /nologo /W4 /O2 /D_CRT_SECURE_NO_WARNINGS src\nno-agent.c /Fo:"%OUT%\\" /Fe:"%OUT%\nno-agent.exe" /link ws2_32.lib iphlpapi.lib wtsapi32.lib advapi32.lib || exit /b 1
copy /y web\index.html "%OUT%\index.html" >nul || exit /b 1
"%OUT%\nno-watcher.exe" --selftest || exit /b 1
"%OUT%\nno-agent.exe" --selftest || exit /b 1
echo Built %OUT%\nno-watcher.exe (host) and %OUT%\nno-agent.exe (for company laptops)
