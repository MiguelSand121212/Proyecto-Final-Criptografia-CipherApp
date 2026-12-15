@echo off
setlocal
cd /d "%~dp0"
if not exist "dist\CipherApp\Cifra.jar" goto compilar
if exist "dist\CipherApp\biblioteca-cripto.jar" goto iniciar
:compilar
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Compilar.ps1"
if errorlevel 1 goto fallo
:iniciar
java -jar "dist\CipherApp\Cifra.jar"
if errorlevel 1 goto fallo
exit /b 0
:fallo
echo Revisa el mensaje anterior. Cifra requiere Java 21 o posterior.
pause
exit /b 1
