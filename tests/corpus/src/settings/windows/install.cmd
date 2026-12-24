@echo off
setlocal
rem openssl md5 is only named in this note.
set "HERE=%~dp0"
if not exist "%HERE%server.pem" (
    openssl req -x509 -newkey rsa:3072 -sha256 -nodes -keyout server.key -out server.pem
)
certutil -hashfile "%HERE%tool.zip" SHA512
signtool.exe sign /fd SHA256 /tr http://time.example /td SHA256 tool.exe
