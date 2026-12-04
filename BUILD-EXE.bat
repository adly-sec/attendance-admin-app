@echo off
cd /d "%~dp0"
where node >nul 2>nul || (echo Install Node.js LTS first from nodejs.org & pause & exit /b)
if not exist icon.png certutil -f -decode icon.b64 icon.png >nul
call npm install
call npm run pack
echo Done. Find the program in the dist folder.
pause
