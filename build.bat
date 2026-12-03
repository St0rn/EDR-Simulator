@echo off
setlocal
call "%~dp0build-msvc.cmd"
exit /b %errorlevel%
