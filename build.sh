#!/usr/bin/env bash
# Builds "Solace Scanner.exe" from the source in this repo. Needs mono (mcs).
# Linux/macOS: install mono-complete.  Windows: use the mono or Visual Studio C# compiler (csc) with the same options.
set -e
cd "$(dirname "$0")"
mkdir -p out
sed -e 's/@TITLE@/Solace Scanner/g' -e 's/@SCRIPT@/Solace_Scanner.ps1/g' -e 's/@REPORT@/Solace Scanner Report.txt/g' \
    -e 's/@APPDIR@/Solace-Scanner/g' -e 's/@DESC@/Solace Scanner - read-only threat scanner/g' -e 's/1\.1\.1\.0/1.1.3.0/g' \
    src/Launcher.template.cs > out/Launcher.cs
mcs -d:SCANNER -r:System.IO.Compression.dll -target:exe -platform:anycpu -win32icon:assets/solace.ico -win32manifest:src/app.manifest \
    -resource:src/Solace_Scanner.ps1,Solace_Scanner.ps1 -out:"out/Solace Scanner.exe" out/Launcher.cs src/JarScan.cs src/FileScan.cs
sha256sum "out/Solace Scanner.exe"
