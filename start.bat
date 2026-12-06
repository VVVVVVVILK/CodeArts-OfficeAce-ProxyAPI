@echo off
chcp 65001 >nul
title CodeArts / OfficeAce ProxyAPI (CODEACE 2API)
if not exist codearts2api.exe (
    echo [BUILD] Compiling codearts2api.exe...
    go build -o codearts2api.exe ./cmd/codearts2api
    if errorlevel 1 (
        echo [ERROR] Build failed!
        pause
        exit /b 1
    )
)
codearts2api.exe
pause
