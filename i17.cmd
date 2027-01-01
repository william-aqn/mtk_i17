@echo off
setlocal DisableDelayedExpansion
set "status=0"
set "file="
set "batch="
if not "%~2"=="" exit /b 2
if /I "%~1"=="--check" set "batch=1"
if not "%~1"=="" if not defined batch set "file=%~f1"
pushd "%~dp0" || exit /b 1
set "oldcp="
for /f "tokens=2 delims=:" %%C in ('chcp') do set "oldcp=%%C"
chcp 65001 >nul
where uv >nul 2>nul
if errorlevel 1 goto missing
set "py=uv run --offline --no-project --python 3.14 python -B -X utf8"
set "deps=--with pyserial==3.5"
rem begin development
if exist "build_v315.py" set "deps=--with pyserial==3.5 --with unicorn==2.1.4"
rem end development
set "device=uv run --offline --no-project --python 3.14 %deps% python -B -X utf8"
if defined batch goto fullcheck
if defined file goto drop

:menu
echo(
echo    i17 Air   /   V315
echo(
echo    1   Подготовить ПК
echo    2   Проверить сборку
echo(
echo    3   Резервная копия
echo    4   Установить прошивку
echo    5   Восстановить из копии
echo(
echo    6   Контакты
echo    7   Обновить базу сот
echo    8   Интернет-радио
echo    9   Снимок экрана по USB
echo(
echo    0   Выход
echo(
choice /C 1234567890 /N /M "Выберите пункт [0-9] "
if errorlevel 10 goto done
if errorlevel 9 goto shot
if errorlevel 8 goto radio
if errorlevel 7 goto cells
if errorlevel 6 goto contacts
if errorlevel 5 goto restore
if errorlevel 4 goto install
if errorlevel 3 goto backup
if errorlevel 2 goto fullcheck
if errorlevel 1 goto prepare
goto done

:prepare
uv run --no-project --python 3.14 %deps% python -B -X utf8 -c "import sys,serial,ssl; assert sys.version_info[:2]==(3,14) and serial.VERSION=='3.5'; print('OK - Python',sys.version.split()[0], 'pyserial',serial.VERSION)"
goto again
:backup
%device% -m firmware_i17 backup
goto again
:install
%device% -m firmware_i17 install
goto again
:restore
%device% -m firmware_i17 restore
goto again
:contacts
%py% -m firmware_i17.contacts
goto again
:cells
%py% cells_v315.py
goto again
:radio
%py% -m firmware_i17.radio
goto again
:shot
%device% -m firmware_i17.screenshot
goto again

:drop
if /I "%~x1"==".csv" goto csv
if /I "%~x1"==".gz" goto csv
%py% -m firmware_i17.contacts "%file%"
goto again
:csv
%py% cells_v315.py "%file%"
goto again

:fullcheck
echo Проверка файлов на ПК без обращения к телефону
rem begin development
if exist "images\" goto packaged
if not exist "recovery_check.py" goto packaged
%device% recovery_check.py --check
if errorlevel 1 goto failed
goto tools
:packaged
rem end development
%device% -m firmware_i17.verify
if errorlevel 1 goto failed
:tools
%device% -m firmware_i17 backup --check
if errorlevel 1 goto failed
%device% -m firmware_i17 install --check
if errorlevel 1 goto failed
%device% -m firmware_i17 restore --check
if errorlevel 1 goto failed
%py% -m firmware_i17.contacts --check
if errorlevel 1 goto failed
%py% cells_v315.py --check
if errorlevel 1 goto failed
%py% -m firmware_i17.radio --check
if errorlevel 1 goto failed
%device% -m firmware_i17.screenshot --check
if errorlevel 1 goto failed
echo Проверка завершена.
set "status=0"
goto finish

:missing
echo Не найден uv. Установите его по инструкции в docs\install.md и откройте i17.cmd заново.
set "status=1"
if not defined batch pause
goto done
:failed
echo Проверка не завершена. При первом запуске выберите пункт 1.
set "status=1"
goto finish
:again
set "status=%ERRORLEVEL%"
:finish
if defined batch goto done
echo(
pause
if defined file goto done
set "status=0"
goto menu

:done
popd
if defined oldcp chcp %oldcp% >nul
exit /b %status%
