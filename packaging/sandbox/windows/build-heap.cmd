@echo off
setlocal
rem Run in the isolated build output directory; no application-supplied commands.
set "VC="
for %%E in (Enterprise Professional Community BuildTools) do (
  if not defined VC if exist "%ProgramFiles%\Microsoft Visual Studio\2022\%%E\VC\Auxiliary\Build\vcvars64.bat" set "VC=%ProgramFiles%\Microsoft Visual Studio\2022\%%E\VC\Auxiliary\Build\vcvars64.bat"
)
if not defined VC exit /b 2
call "%VC%"
if errorlevel 1 exit /b 1
cl /nologo /std:c++17 /EHsc /W4 /MT /guard:cf /DUNICODE /D_UNICODE /DOV_HEAP_ONLY "%~dp0boundary-worker.cpp" /Fe:boundary-worker.exe /link /DYNAMICBASE /NXCOMPAT
if errorlevel 1 exit /b 1
cl /nologo /std:c++17 /EHsc /W4 /MT /guard:cf /DUNICODE /D_UNICODE /DOV_HEAP_ONLY "%~dp0appcontainer-check.cpp" /Fe:openveyra-heap.exe /link /DYNAMICBASE /NXCOMPAT
if errorlevel 1 exit /b 1
exit /b 0
