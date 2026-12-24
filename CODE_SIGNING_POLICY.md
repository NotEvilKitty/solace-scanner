# Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

## What gets signed

Only `Solace Scanner.exe`, built from the source in this repository by GitHub Actions (`.github/workflows/release.yml`) on GitHub-hosted runners. Nothing built on a personal PC is signed. Every signing request is approved by hand.

## Team roles

| Role | Members |
|---|---|
| Authors (committers) | [NotEvilKitty](https://github.com/NotEvilKitty) |
| Reviewers | [NotEvilKitty](https://github.com/NotEvilKitty) |
| Approvers | [NotEvilKitty](https://github.com/NotEvilKitty) |

Changes from people outside the team are only merged after review. All team members use multi-factor authentication on GitHub and SignPath.

## Privacy policy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. Solace Scanner makes no network connections. It can ask the Microsoft Defender already on your PC to scan; Defender's own settings decide what Defender does. The report is saved only on your Desktop.

## Changes to your system

None. Solace Scanner is read-only: it never deletes, moves or changes anything.

## Uninstall

There is nothing to install. To remove it, delete the exe, the report on your Desktop, and the folder `%LOCALAPPDATA%\Solace-Scanner`.

## Check a signed file

In PowerShell: `Get-AuthenticodeSignature ".\Solace Scanner.exe" | Format-List Status, SignerCertificate`. The signer must be **SignPath Foundation**.
