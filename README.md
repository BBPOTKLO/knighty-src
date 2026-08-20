# Knighty

Jailbreak detection bypass for **Dopamine 3 / iOS 18**. Injects like a normal tweak and hooks detection APIs — it does **not** disable injection like Dopamine Hide Jailbreak.

Source is in the private `knighty-src` repo. Public GitHub + Sileo only get binaries.

## Install with Sileo

Add this source:

```
https://bbpotklo.github.io/knighty/
```

Then search **Knighty**, install, respring.

Also add **opa334's repo** in Sileo if you don't have it (`https://opa334.github.io`) — Knighty needs **AltList** for the app picker.

Keep Dopamine **Hide Jailbreak** off.

## Settings

After install, open the **Settings** app. **Knighty** is in the main list with your other tweaks (near the bottom).

- **Enabled** — master switch
- **All Applications** — on = every app (except Sileo/Filza/Settings). Off = only apps you pick
- **Enabled Applications** — Crane-style list with a switch per app (needs AltList). If that page is empty, use **Knighty Applications** in the main Settings list.
- Hook toggles for files, tweaks, URL schemes, Frida ports, VPN, debugger flag
Respring from Sileo after changing settings if an app still sees the jailbreak.

## Choicy

For apps that still detect you: inject **only Knighty** for that app. Disable Crane, Ghost, and other UI tweaks there.

## Build locally

```bash
export THEOS=~/theos
make clean
make package THEOS_PACKAGE_SCHEME=rootless FINALPACKAGE=1 ARCHS="arm64 arm64e"
```

## What it hooks

| Layer | Hooks |
|-------|--------|
| Filesystem | `stat`, `lstat`, `access`, `open`, `fopen`, `readlink`, `realpath`, `getattrlist`, `statfs`, `syscall`, `NSFileManager` |
| URLs | `canOpenURL`, Launch Services Sileo/Filza checks |
| Dyld | `_dyld_get_image_name`, `dladdr`, `task_info(TASK_DYLD_INFO)` |
| Network | `connect` to localhost `:27042` / `:27043`; VPN hide (`getifaddrs` utun/ipsec, proxy `__SCOPED__`, Network `.other`) |
| Anti-debug | `sysctl` `P_TRACED` |
