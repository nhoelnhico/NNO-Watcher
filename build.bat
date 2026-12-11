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
call "%VCVARS%" >nul || exit /b 1

if not exist bin mkdir bin
cl /nologo /W4 /O2 /D_CRT_SECURE_NO_WARNINGS src\nno-watcher.c /Fo:bin\ /Fe:bin\nno-watcher.exe /link ws2_32.lib iphlpapi.lib || exit /b 1
copy /y web\index.html bin\index.html >nul || exit /b 1
bin\nno-watcher.exe --selftest || exit /b 1
echo Built bin\nno-watcher.exe
