@echo off
rem Builds the website and starts it:
rem   web fw.hex              or an ELF file, or a project: fw.hex.holodec
rem   web fw.hex -port=8020   all options go to holodec-web; without any it lists them
rem Ctrl-C stops it.
setlocal

where odin >nul 2>nul
if errorlevel 1 (
	echo web.bat: odin is not on the PATH, see README.md for the release that is needed 1>&2
	exit /b 1
)

if not exist "%~dp0build" mkdir "%~dp0build"
odin build "%~dp0holodec-web" -out:"%~dp0build\holodec-web.exe" -vet -strict-style
if errorlevel 1 (
	echo web.bat: the build failed. If the website is still running, its program cannot be replaced: stop it first, 1>&2
	echo or start build\holodec-web.exe yourself for a second one. 1>&2
	exit /b 1
)
"%~dp0build\holodec-web.exe" %*
exit /b %errorlevel%
