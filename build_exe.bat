@echo off
setlocal

echo ----------------------------------------
echo Step 1: Building mlstub.exe...
echo ----------------------------------------
pushd mlstub
call build.bat
if %ERRORLEVEL% NEQ 0 (
    popd
    echo mlstub build failed!
    exit /b %ERRORLEVEL%
)
popd

echo.
echo ----------------------------------------
echo Step 2: Installing Python dependencies...
echo ----------------------------------------
.\.venv\Scripts\pip install pyinstaller winfspy

set EXTRA_DATA=--add-data "mlcore\mlcore.dll;mlcore" --add-data "mlstub\mlstub.exe;mlstub"
if exist "drivers\winfsp.msi" (
    echo Including embedded WinFsp installer: drivers\winfsp.msi
    set EXTRA_DATA=%EXTRA_DATA% --add-data "drivers\winfsp.msi;drivers"
) else (
    echo [Note] drivers\winfsp.msi not found. Place official WinFsp MSI in drivers\winfsp.msi to bundle offline driver setup.
)

echo.
echo ----------------------------------------
echo Step 3: Building MyLocker Portable...
echo ----------------------------------------
.\.venv\Scripts\pyinstaller --noconfirm --onedir --windowed ^
    %EXTRA_DATA% ^
    --icon NONE ^
    --name MyLocker ^
    gui\app.py

if %ERRORLEVEL% NEQ 0 (
    echo Build failed!
    exit /b %ERRORLEVEL%
)

echo.
echo ----------------------------------------
echo Build Succeeded!
echo Portable application is located in "dist\MyLocker"
echo ----------------------------------------
