@echo off
setlocal
pushd "%~dp0"
"%~dp0eanaly.exe" %*
set "EANALY_EXIT_CODE=%ERRORLEVEL%"
echo.
pause
popd
exit /b %EANALY_EXIT_CODE%
