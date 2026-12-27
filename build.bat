@echo off
rem Builds build\holodec.exe, the command line tool, and build\holodec-web.exe, the website.
rem Options go to odin: build.bat -o:speed makes faster programs, but takes longer.
rem web.bat builds only the website and starts it.
setlocal

where odin >nul 2>nul
if errorlevel 1 (
	echo build.bat: odin is not on the PATH, see README.md for the release that is needed 1>&2
	exit /b 1
)

if not exist "%~dp0build" mkdir "%~dp0build"
odin build "%~dp0src" -out:"%~dp0build\holodec.exe" -vet -strict-style %*
if errorlevel 1 (
	echo build.bat: building holodec.exe failed 1>&2
	exit /b 1
)
odin build "%~dp0holodec-web" -out:"%~dp0build\holodec-web.exe" -vet -strict-style %*
if errorlevel 1 (
	echo build.bat: building holodec-web.exe failed. While the website is running, its program cannot be replaced. 1>&2
	exit /b 1
)
echo built build\holodec.exe and build\holodec-web.exe
