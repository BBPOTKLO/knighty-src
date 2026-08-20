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
- **Knighty Applicationlist** — only these apps get Knighty hooks (same icon). Enable Dasher here. InstaPay and Ana Vodafone are always hidden when Knighty is on.
- Hook toggles for files, tweaks, URL schemes, Frida ports, VPN, debugger flag
Respring from Sileo after changing settings if an app still sees the jailbreak.

## Choicy

Choicy can sit next to Knighty. Install **Knighty 1.1.28+** first, then Choicy, then userspace reboot.

In Choicy, for InstaPay / Ana Vodafone: leave **Knighty** on, turn **Crane** and **Ghost** off. Do not disable tweak injection for SpringBoard.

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
| VM map | `mach_vm_region` / `vm_region` skip jb dylibs and nameless ElleKit trampoline pages |
| Network | `connect` to localhost `:27042` / `:27043`; VPN hide (`getifaddrs` utun/ipsec, proxy `__SCOPED__`, Network `.other`) |
| Anti-debug | `sysctl` `P_TRACED` |
