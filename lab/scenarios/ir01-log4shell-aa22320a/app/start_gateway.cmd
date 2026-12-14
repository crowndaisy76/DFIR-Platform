@echo off
setlocal
set BASE_DIR=C:\CorpGateway
if not exist "%BASE_DIR%\logs" mkdir "%BASE_DIR%\logs"
cd /d "%BASE_DIR%"
"%BASE_DIR%\jdk8\bin\java.exe" -Xms128m -Xmx512m -Dlog4j.configurationFile="%BASE_DIR%\conf\log4j2.xml" -cp "%BASE_DIR%\app\CorpGatewayPortal.jar;%BASE_DIR%\lib\*" CorpGatewayPortal 8080
