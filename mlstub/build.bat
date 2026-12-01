@echo off
echo Compiling mlstub.exe with MinGW GCC...
gcc -O2 -Wall -Wextra -mwindows stub.c -o mlstub.exe -luser32 -lkernel32 -ladvapi32
if %ERRORLEVEL% NEQ 0 (
    echo Build failed!
    exit /b %ERRORLEVEL%
)
echo Build succeeded: mlstub.exe
