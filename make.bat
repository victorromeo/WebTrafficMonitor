@echo off
rem Web Traffic Monitor. The Makefile for Windows; run "make help" for the
rem list of targets. Needs only Go 1.24 or later.
setlocal EnableExtensions DisableDelayedExpansion
pushd "%~dp0"
if not exist go.mod (
	echo Cannot open the folder %~dp0 1>&2
	exit /b 1
)

set "TARGETS="
:parse
if "%~1"=="" goto run
if "%~1"=="/?" goto usage
rem cmd splits PKG=./engine at the equals sign, so the value comes next.
if /i "%~1"=="PKG" goto setpkg
if /i "%~1"=="RUN" goto setrun
if /i "%~1"=="FUZZTIME" goto setfuzz
set "TARGETS=%TARGETS% "%~1""
shift
goto parse
:setpkg
set "PKG=%~2"
goto next
:setrun
set "RUN=%~2"
goto next
:setfuzz
set "FUZZTIME=%~2"
:next
shift
shift
goto parse
:usage
set "TARGETS=help"

:run
if not defined TARGETS set "TARGETS=all"
if not defined PKG set "PKG=./..."
if not defined FUZZTIME set "FUZZTIME=15s"
set "TESTFLAGS="
if defined RUN set TESTFLAGS=-run "%RUN%"

rem Never download anything: the program has no dependencies outside Go itself.
set "GOPROXY=off"
set "GOTOOLCHAIN=local"

set "CODE=0"
for %%t in (%TARGETS%) do (
	call :target "%%~t"
	if errorlevel 1 goto failed
)
goto done
:failed
set "CODE=1"
echo make: failed 1>&2
:done
popd
exit /b %CODE%

:target
for %%k in (all help build test race fuzz bench fmt vet check demo dist clean) do if /i "%~1"=="%%k" goto do_%%k
for %%k in (windows-amd64 darwin-arm64 darwin-amd64 linux-amd64 linux-arm64) do if /i "%~1"=="dist-%%k" goto do_dist_one
echo Unknown target "%~1". Run "make help" for the list. 1>&2
exit /b 1

:needgo
where go >nul 2>nul
if not errorlevel 1 exit /b 0
echo Go was not found. Install Go 1.24 or later and open a new window. 1>&2
exit /b 1

:do_all
call :do_build
if errorlevel 1 exit /b 1
call :do_test
if errorlevel 1 exit /b 1
exit /b 0

:do_help
echo   make all     Build the program and run the tests (the default)
echo   make help    Show this list
echo   make build   Build the program for this computer
echo   make test    Run the tests; narrow with PKG=./engine or RUN=TestListHistory
echo   make race    Run the tests with the race detector (slow, needs a C compiler)
echo   make fuzz    Feed random input to the log and country file readers
echo   make bench   Measure speed
echo   make fmt     Format the code
echo   make vet     Look for formatting problems and likely mistakes
echo   make check   Everything to run before a commit
echo   make demo    Start the dashboard with simulated traffic
echo   make dist    Build the packages for Windows, macOS and Linux in dist\
echo   make clean   Remove what was built
echo In PowerShell, write .\make instead of make.
exit /b 0

:do_build
call :needgo
if errorlevel 1 exit /b 1
echo go build -trimpath -o wtm.exe .
go build -trimpath -o wtm.exe .
if not "%errorlevel%"=="0" exit /b 1
exit /b 0

:do_test
call :needgo
if errorlevel 1 exit /b 1
echo go test %TESTFLAGS% %PKG%
go test %TESTFLAGS% %PKG%
if not "%errorlevel%"=="0" exit /b 1
exit /b 0

:do_race
call :needgo
if errorlevel 1 exit /b 1
setlocal
set "CGO_ENABLED=1"
echo go test -race %TESTFLAGS% %PKG%
go test -race %TESTFLAGS% %PKG%
if not "%errorlevel%"=="0" exit /b 1
exit /b 0

:do_fuzz
call :needgo
if errorlevel 1 exit /b 1
go test ./parse -run "^$" -fuzz FuzzParse -fuzztime %FUZZTIME%
if not "%errorlevel%"=="0" exit /b 1
go test ./geo -run "^$" -fuzz FuzzMMDB -fuzztime %FUZZTIME%
if not "%errorlevel%"=="0" exit /b 1
exit /b 0

:do_bench
call :needgo
if errorlevel 1 exit /b 1
go test -run "^$" -bench . %PKG%
if not "%errorlevel%"=="0" exit /b 1
exit /b 0

:do_fmt
call :needgo
if errorlevel 1 exit /b 1
go fmt ./...
if not "%errorlevel%"=="0" exit /b 1
exit /b 0

:do_vet
call :needgo
if errorlevel 1 exit /b 1
setlocal
set "BAD="
for /f "delims=" %%f in ('gofmt -l .') do (
	echo Not formatted: %%f
	set "BAD=1"
)
if defined BAD (
	echo Run "make fmt" first. 1>&2
	exit /b 1
)
echo go vet ./...
go vet ./...
if not "%errorlevel%"=="0" exit /b 1
exit /b 0

:do_check
call :do_vet
if errorlevel 1 exit /b 1
call :do_build
if errorlevel 1 exit /b 1
call :do_test
if errorlevel 1 exit /b 1
exit /b 0

:do_demo
call :do_build
if errorlevel 1 exit /b 1
wtm.exe demo
if not "%errorlevel%"=="0" exit /b 1
exit /b 0

:do_dist_one
set "ONE=%~1"
call :needgo
if errorlevel 1 exit /b 1
go run ./tools/dist %ONE:~5%
if not "%errorlevel%"=="0" exit /b 1
exit /b 0

:do_dist
call :needgo
if errorlevel 1 exit /b 1
go run ./tools/dist
if not "%errorlevel%"=="0" exit /b 1
exit /b 0

:do_clean
if exist dist rmdir /s /q dist
if exist wtm del /q wtm
if exist wtm.exe del /q wtm.exe
exit /b 0
