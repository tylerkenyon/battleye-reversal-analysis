# BattlEye (`BEDaisy.sys` / `BEService` / `BE.dll`) — Sample Inventory

> **Collection Root:** `T:\BattlEye Reversal\samples\`

## 1. Driver & Services (`samples/01_Driver_and_Services/`)

| File | Size (Bytes) | Arch | Timestamp (UTC) | SHA-256 | Notes |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `BEDaisy.sys` | `40,060,656` | x64 | `2026-10-12 13:11:53` | `e7bcf344eefa7a4ebea9b048e376958a5ad711489249033fa480a7ec8b6c018e` | Kernel-mode anti-cheat driver (`BEDaisy.pdb`); 1 IAT import (`ntoskrnl.exe!RtlPcToFileHeader`); 39.9 MB VMProtect/custom VM section (`0x31000`). |
| `BEService.exe` | `29,005,032` | x64 | `2026-10-12 17:11:35` | `dd3d72df4e9866c2e02d64460ed86ae170334133a78c98a8574b2bd94ba1dcd0` | Shared BattlEye Windows Service (`BEService`); `.packer0`/`.packer1` (`SizeOfRawData=0` on `.text`..`.pdata`, unpacked at runtime in memory). |
| `BEService_fn.exe` | `15,747,368` | x64 | `2024-04-15 21:31:36` | `d5cc5c103ecc960d4b2db5405bfdf2aaf0e175cbfce4c82d59dd5a30228c0973` | Fortnite-specific `BEService` binary (`.be0`/`.be1`/`.be2` packed sections; 5 single-import DLLs). |
| `BEService_r6s.exe` | `29,005,032` | x64 | `2026-10-12 17:11:35` | `dd3d72df4e9866c2e02d64460ed86ae170334133a78c98a8574b2bd94ba1dcd0` | Identical to `BEService.exe` (Rainbow Six Siege service instance). |

## 2. Fortnite Local Cache (`samples/02_Fortnite_BattlEye/`)

Source: `C:\Users\Tyler\AppData\Local\BattlEye\fn\`

| File | Size (Bytes) | Notes |
| :--- | :---: | :--- |
| `BELauncher.ini` | `38` | `CachedVersion=1713216696` (matches `BEService_fn.exe` PE timestamp). |
| `BEService_x64.exe` | `15,747,368` | Identical copy of `BEService_fn.exe`. |

## 3. Rainbow Six Siege Local Cache (`samples/03_R6S_BattlEye/`)

Source: `C:\Users\Tyler\AppData\Local\BattlEye\r6s\`

| File | Size (Bytes) | Arch | Timestamp (UTC) | SHA-256 | Notes |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `BE.dll` | `1,356,008` | x64 | `2026-10-30 08:07:09` | `43fa8a70cc8bb7c565b6b22e692098887fb014c6ea1647028cd3573f6b64d1bc` | Game-injected BattlEye client DLL (`BEClient_x64`); `.packer0`/`.packer1` packed; exports `Run`. |
| `BE.dll.sig` | `512` | — | — | — | 4096-bit RSA signature for `BE.dll`. |
| `BELauncher.ini` | `126` | — | — | — | `UserConsentReceived=1`, `CachedVersion=1785901433`, `CachedServiceVersion=1791825095`, `CachedHelperVersion=1793347629`. |
| `BELauncherNew.exe` | `1,407,208` | x86 | `2026-07-13 16:54:15` | `d6ca17ed4fa8f9942c8eaf5f16329e9b3c54e880cc813f5894fbce85cfe43b9f` | BattlEye Launcher (`BELauncher.exe`); `.be0`/`.be1` packed; `https://cdn.battleye.com/%S/%s/%s/%s`. |
| `BEService_x64.exe` | `29,005,032` | x64 | `2026-10-12 17:11:35` | `dd3d72df4e9866c2e02d64460ed86ae170334133a78c98a8574b2bd94ba1dcd0` | Identical copy of `BEService.exe`. |
