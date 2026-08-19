# Knighty

Jailbreak detection bypass for **Dopamine 3 / iOS 18**. Injects like a normal tweak and hooks detection APIs — does **not** disable injection like Hide Jailbreak.

## Install with Sileo

Add this source:

```
https://bbpotklo.github.io/knighty/
```

Then search **Knighty**, install, respring.

Keep Dopamine **Hide Jailbreak** off.

## Choicy

For apps that still detect you: inject **only Knighty** for that app. Disable Crane, Ghost, and other UI tweaks there.

## Build locally

```bash
export THEOS=~/theos
make clean
make package THEOS_PACKAGE_SCHEME=rootless FINALPACKAGE=1
```

## What it hooks

| Layer | Hooks |
|-------|--------|
| Filesystem | `stat`, `lstat`, `access`, `open`, `fopen`, `readlink`, `realpath`, `NSFileManager` |
| URLs | `canOpenURL` (cydia, sileo, filza, …) |
| Dyld | `_dyld_get_image_name`, `dladdr` |
| Network | `connect` to `127.0.0.1:27042` / `27043` |
| Anti-debug | `sysctl` `P_TRACED` |

Path rules live in `src/Rules.m` (Dopamine 3 preboot, `/var/jb`, TweakInject, etc.).
