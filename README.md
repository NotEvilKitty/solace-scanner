# Solace Scanner

A read-only threat scanner for Minecraft players. It looks for token stealers, RATs, miners, infected mods and the hiding places malware uses, then writes one clear report.

Made by **NotEvilKitty** for **Solace** — [solaceclient.com](https://solaceclient.com). Version **1.1.3**. Works on Windows 10 and 11.

## Is it safe?

All the code is here, so you can read it. The `.exe` is only a small launcher (`src/Launcher.cs`). It has the PowerShell script `src/Solace_Scanner.ps1` packed inside. On start it saves that script to `%LOCALAPPDATA%\Solace-Scanner\app\` and runs it with Windows PowerShell. That's all it does.

- It is read-only: it never deletes, moves or changes anything.
- It never reads your passwords, tokens, cookies, browser data or the contents of personal files. Secrets in command lines are masked as *** in the report.
- It has its own scan engine (`src/FileScan.cs`, `src/JarScan.cs`) and can also ask Microsoft Defender to scan.
- Nothing is uploaded. One report file is saved on your Desktop.

## Check it yourself

1. **Read the script:** `src/Solace_Scanner.ps1` is plain text. Everything the tool does is in that file, plus the two scan engines in `src/JarScan.cs` and `src/FileScan.cs`.
2. **Compare with what ran:** after running the exe, open `%LOCALAPPDATA%\Solace-Scanner\app\`. The script there is the same as `src/Solace_Scanner.ps1` in this repo.
3. **Build it yourself:** install the [.NET SDK](https://dotnet.microsoft.com/download) and run `dotnet build -c Release` in this folder. Official releases are built the same way by GitHub Actions (`.github/workflows/release.yml`), never on a personal PC.
4. **Check the release file:** each release lists the SHA256 of its exe. Compare it with `Get-FileHash ".\Solace Scanner.exe"` in PowerShell, or upload the file to [virustotal.com](https://www.virustotal.com).

Until the exe is code-signed, Windows SmartScreen may warn you. Click **More info → Run anyway** only if you got the file from this repo's Releases page.

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org) (once approved). Team roles, privacy policy and how to check a signature: [Code signing policy](CODE_SIGNING_POLICY.md).

## Docs

- [How to run](docs/HOW%20TO%20RUN.txt)
- [What it does, step by step](docs/WHAT%20IT%20DOES.txt)

## License

MIT, see [LICENSE](LICENSE).
