@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ============================================
echo  SecAgent 控制台
echo  启动后浏览器打开: http://127.0.0.1:8771
echo  关闭本窗口即停止服务
echo ============================================
python -m agentui --port 8771
pause
