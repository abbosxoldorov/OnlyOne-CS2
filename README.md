# OnlyOne — CS2 Visual Mod (ExLoader Edition)

Lightweight, 100% offline internal visual modification for **Counter-Strike 2** (Windows x64, DirectX 11).

- **Zero network connections:** no authentication, no telemetry, no auto-updater, no external servers.
- **Minimal dependencies:** compiled with static MSVC runtime (`/MT`), importing only core Windows system DLLs (`KERNEL32`, `USER32`, `GDI32`, `ole32`) with delay-loaded `d3dcompiler_47.dll`.

## Features

- **2D ESP:** Health Bar, Player Name, Weapon Name & Icon, Weapon Ammo, Distance, Off-screen Indicators, Bomb ESP, Dropped Weapons ESP, Spectators List.
- **3D Glow / Chams:** Visible (Open Air), Behind Cover (Occluded), In Smoke, and 6 curated color themes.
- **World & Utilities:** Custom Sky Color, World Brightness (Night Mode), Grenade Trajectory & Timer ESP, Unscoped Sniper Crosshair.
- **Menu & Config:** Multi-language UI (English, Russian, Uzbek), Light/Dark theme, Reset Defaults (turns all features off), clean Unload. Configuration is saved locally at `%APPDATA%\OnlyOne\config.bin`.

## Requirements

- Windows 10 / Windows 11 (64-bit / x64)
- Counter-Strike 2 running on **DirectX 11** (do **not** use `-vulkan`)
- Build tools: Visual Studio 2022 (MSVC x64 C++20), CMake 3.12+, and Ninja (or MSBuild)

## Build Instructions

1. Clone the repository with submodules:
   ```bash
   git clone --recurse-submodules --remote-submodules <REPO_URL>
   cd <REPO_DIR>
   ```

2. Open **x64 Native Tools Command Prompt for VS 2022** and build:
   ```cmd
   cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
   cmake --build build --config Release
   ```

3. The compiled binary is written to `OnlyOne.dll` in the repository root.

## Usage

- Inject `OnlyOne.dll` into `cs2.exe` using **ManualMap** (ExLoader **Stealth** / **Скрытный** mode) after the game has loaded.
- Press **`Insert`** to toggle the menu (opens automatically right after injection; key can be rebound in **Settings**).

## Community & Support

- Telegram: https://t.me/OnlyONE_CS2
