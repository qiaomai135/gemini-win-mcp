@echo off
chcp 65001 >nul
setlocal EnableExtensions

:: ============================================================================
:: gemini-win-mcp On-Demand Launcher (reference copy; canonical packaged template
:: lives at src/gemini_win_mcp/templates/start-template.bat)
:: Close the terminal window(s) when finished to immediately sever access.
:: ============================================================================

set "PROJECT_DIR={{PROJECT_DIR}}"
set "PYTHON_EXE={{PYTHON_EXE}}"
set "CONFIG_PATH={{CONFIG_PATH}}"
set "MCP_HOST={{HOST}}"
set "MCP_PORT={{PORT}}"
set "MCP_PUBLIC_URL={{PUBLIC_URL}}"
set "TUNNEL_PROVIDER={{TUNNEL_PROVIDER}}"
set "TUNNEL_BINARY={{TUNNEL_BINARY}}"
set "TUNNEL_DOMAIN={{TUNNEL_DOMAIN}}"
set "NGROK_INSPECT_FLAG={{NGROK_INSPECT_FLAG}}"

:: 1. Refuse to run with Administrator privileges.
net session >nul 2>&1
if %errorlevel%==0 (
    echo [ERROR] Refusing to start gemini-win-mcp under Administrator privileges.
    echo         Please double-click as a standard Windows user.
    pause
    exit /b 1
)

if not exist "%PYTHON_EXE%" (
    echo [ERROR] Python executable not found: "%PYTHON_EXE%"
    echo         Run `uv sync --no-editable` inside "%PROJECT_DIR%" first.
    pause
    exit /b 1
)

if not exist "%CONFIG_PATH%" (
    echo [ERROR] Config file not found: "%CONFIG_PATH%"
    echo         Run `uv run --no-sync gemini-win-mcp init` first.
    pause
    exit /b 1
)

:: 2. Check if target port is already listening and verify issuer match.
set "REUSE_SERVER=0"
powershell -NoProfile -NonInteractive -Command ^
  "$conn = Get-NetTCPConnection -LocalAddress '%MCP_HOST%' -LocalPort %MCP_PORT% -State Listen -ErrorAction SilentlyContinue; " ^
  "if (-not $conn) { exit 0 }; " ^
  "try { $h = Invoke-RestMethod -Uri 'http://%MCP_HOST%:%MCP_PORT%/healthz' -TimeoutSec 2; " ^
  "  if ($h.service -eq 'gemini-win-mcp' -and $h.issuer -eq '%MCP_PUBLIC_URL%') { exit 10 } " ^
  "  else { Write-Host '[ERROR] Port %MCP_PORT% is occupied by a different issuer:' $h.issuer; exit 2 } " ^
  "} catch { Write-Host '[ERROR] Port %MCP_PORT% is already occupied by another process.'; exit 2 }"
set "PORT_RC=%errorlevel%"
if "%PORT_RC%"=="2" (
    pause
    exit /b 1
)
if "%PORT_RC%"=="10" (
    echo [INFO] Reusing running gemini-win-mcp server on %MCP_HOST%:%MCP_PORT%.
    set "REUSE_SERVER=1"
)

set "SERVER_CMD=call "%PYTHON_EXE%" -m gemini_win_mcp.cli serve --config "%CONFIG_PATH%""

set "TUNNEL_CMD="
if /I "%TUNNEL_PROVIDER%"=="ngrok" goto :set_ngrok
if /I "%TUNNEL_PROVIDER%"=="cloudflared" goto :set_cloudflared
if /I "%TUNNEL_PROVIDER%"=="tailscale" goto :set_tailscale
goto :tunnel_ready

:set_ngrok
set "TUNNEL_CMD=call "%TUNNEL_BINARY%" http --url=%TUNNEL_DOMAIN% %NGROK_INSPECT_FLAG% http://%MCP_HOST%:%MCP_PORT%"
goto :tunnel_ready

:set_cloudflared
set "TUNNEL_CMD=call "%TUNNEL_BINARY%" tunnel run %TUNNEL_DOMAIN%"
goto :tunnel_ready

:set_tailscale
set "TUNNEL_CMD=call "%TUNNEL_BINARY%" funnel %MCP_PORT%"
goto :tunnel_ready

:tunnel_ready
:: 3. Launch in a single split-pane Windows Terminal window if available.
where wt.exe >nul 2>&1
if errorlevel 1 goto :launch_cmd

if "%REUSE_SERVER%"=="1" goto :wt_reuse
if defined TUNNEL_CMD goto :wt_both
wt.exe -w new -d "%PROJECT_DIR%" --title "gemini-win-mcp" cmd /k %SERVER_CMD%
exit /b 0

:wt_both
wt.exe -w new -d "%PROJECT_DIR%" --title "gemini-win-mcp" cmd /k %SERVER_CMD% ; split-pane -V -d "%PROJECT_DIR%" --title "tunnel (%TUNNEL_PROVIDER%)" cmd /k %TUNNEL_CMD%
exit /b 0

:wt_reuse
if defined TUNNEL_CMD goto :wt_tunnel_only
echo [INFO] Server is already running and tunnel provider is manual.
pause
exit /b 0

:wt_tunnel_only
wt.exe -w new -d "%PROJECT_DIR%" --title "tunnel (%TUNNEL_PROVIDER%)" cmd /k %TUNNEL_CMD%
exit /b 0

:launch_cmd
if "%REUSE_SERVER%"=="0" start "gemini-win-mcp Server" /D "%PROJECT_DIR%" cmd /k %SERVER_CMD%
if defined TUNNEL_CMD start "gemini-win-mcp Tunnel (%TUNNEL_PROVIDER%)" /D "%PROJECT_DIR%" cmd /k %TUNNEL_CMD%
exit /b 0
