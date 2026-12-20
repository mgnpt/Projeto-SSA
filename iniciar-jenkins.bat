@echo off
rem Arranca o Jenkins do projeto SSA (pasta SSA\B) e abre-o no browser.
cd /d "%~dp0"
echo Pasta: %CD%
docker info >nul 2>&1
if errorlevel 1 (
  echo.
  echo O Docker Desktop nao esta a correr. Abre-o, espera por "Engine running" e volta a correr este ficheiro.
  pause
  exit /b 1
)
if not exist .env (
  echo A criar o ficheiro .env com uma password nova para o Jenkins...
  powershell -NoProfile -Command "$c='abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'.ToCharArray(); $p=-join (1..20 | ForEach-Object { $c | Get-Random }); (Get-Content .env.example) -replace '^JENKINS_ADMIN_PASSWORD=.*', ('JENKINS_ADMIN_PASSWORD=' + $p) | Set-Content -Encoding ascii .env"
)
for /f "tokens=1,* delims==" %%a in ('findstr /b "JENKINS_ADMIN_PASSWORD=" .env') do set JPASS=%%b
echo.
echo A construir e arrancar o Jenkins (a primeira vez demora alguns minutos)...
docker compose up -d --build
if errorlevel 1 (
  echo.
  echo O docker compose falhou. Tira um print desta janela.
  pause
  exit /b 1
)
echo.
echo A esperar que o Jenkins responda em http://localhost:8080 ...
:espera
timeout /t 5 /nobreak >nul
curl -s -o nul -w "%%{http_code}" http://localhost:8080/login | findstr "200" >nul
if errorlevel 1 goto espera
echo.
echo ============================================================
echo  Jenkins pronto em http://localhost:8080
echo  Utilizador: admin
echo  Password:   %JPASS%
echo ============================================================
echo.
echo Deixa esta janela aberta ate fazeres login.
pause
