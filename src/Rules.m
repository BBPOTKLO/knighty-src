#import "Rules.h"

#import <string.h>
#import <strings.h>
#import <ctype.h>

static bool VeilContains(const char *haystack, const char *needle) {
    if (!haystack || !needle) return false;
    return strcasestr(haystack, needle) != NULL;
}

static bool VeilHasPrefix(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    size_t n = strlen(prefix);
    return strncasecmp(s, prefix, n) == 0;
}

bool VeilShouldHidePath(const char *path) {
    if (!path || !path[0]) return false;

    /* Rootless / classic mount points */
    if (VeilHasPrefix(path, "/var/jb")) return true;
    if (VeilHasPrefix(path, "/private/var/jb")) return true;
    if (VeilHasPrefix(path, "/var/LIY")) return true;
    if (VeilHasPrefix(path, "/var/binpack")) return true;

    /* Dopamine 2/3 preboot layout (iOS 18) */
    if (VeilContains(path, "/private/preboot/") && VeilContains(path, "dopamine")) return true;
    if (VeilContains(path, "/preboot/") && VeilContains(path, "procursus")) return true;
    if (VeilContains(path, "procursus")) return true;
    if (VeilContains(path, "TweakInject")) return true;
    if (VeilContains(path, "systemhook")) return true;
    if (VeilContains(path, ".jbroot")) return true;

    /* Package managers / tools */
    if (VeilContains(path, "/apt")) return true;
    if (VeilContains(path, "/bin/bash")) return true;
    if (VeilContains(path, "/bin/sh") && VeilContains(path, "/jb")) return true;
    if (VeilContains(path, "/usr/bin/ssh")) return true;
    if (VeilContains(path, "/usr/sbin/sshd")) return true;
    if (VeilContains(path, "/etc/apt")) return true;
    if (VeilContains(path, "Cydia")) return true;
    if (VeilContains(path, "Sileo")) return true;
    if (VeilContains(path, "Zebra")) return true;
    if (VeilContains(path, "Filza")) return true;
    if (VeilContains(path, "substrate")) return true;
    if (VeilContains(path, "substitute")) return true;
    if (VeilContains(path, "ellekit")) return true;
    if (VeilContains(path, "frida")) return true;
    if (VeilContains(path, "FridaGadget")) return true;
    if (VeilContains(path, "libhooker")) return true;
    if (VeilContains(path, "TweakLoader")) return true;
    if (VeilContains(path, "MobileSubstrate")) return true;
    if (VeilContains(path, "jailbreak")) return true;

    /* Common detector probe paths */
    static const char *probes[] = {
        "/Applications/Cydia.app",
        "/Applications/Sileo.app",
        "/Applications/Filza.app",
        "/Applications/blackra1n.app",
        "/Applications/FakeCarrier.app",
        "/Applications/Icy.app",
        "/Applications/IntelliScreen.app",
        "/Applications/MxTube.app",
        "/Applications/RockApp.app",
        "/Applications/SBSettings.app",
        "/Applications/WinterBoard.app",
        "/Library/MobileSubstrate",
        "/usr/libexec/cydia",
        "/usr/libexec/sftp-server",
        "/.bootstrapped_electra",
        "/.installed_unc0ver",
        "/.installed_dopamine",
        "/jb/lzma",
        "/.cydia_no_stash",
        "/usr/share/jailbreak",
        NULL
    };

    for (int i = 0; probes[i]; i++) {
        if (VeilHasPrefix(path, probes[i])) return true;
    }

    return false;
}

bool VeilShouldHideDylibPath(const char *path) {
    if (!path || !path[0]) return false;
    if (VeilShouldHidePath(path)) return true;

    static const char *needles[] = {
        "Veil.dylib",
        "Shadow.dylib",
        "Crane",
        "Ghost",
        "Choicy",
        "libellekit",
        "systemhook",
        "TweakInject",
        "frida",
        "FridaGadget",
        "cycript",
        "substrate",
        "substitute",
        "hooker",
        "jailbreak",
        NULL
    };

    for (int i = 0; needles[i]; i++) {
        if (VeilContains(path, needles[i])) return true;
    }

    return false;
}

bool VeilShouldHideURLScheme(const char *scheme) {
    if (!scheme || !scheme[0]) return false;

    static const char *blocked[] = {
        "cydia",
        "sileo",
        "zbra",
        "filza",
        "undecimus",
        "activator",
        "db-tweak",
        NULL
    };

    for (int i = 0; blocked[i]; i++) {
        if (strcasecmp(scheme, blocked[i]) == 0) return true;
    }

    return false;
}

bool VeilShouldHideBundleId(const char *bundleId) {
    if (!bundleId || !bundleId[0]) return false;

    static const char *blocked[] = {
        "org.coolstar.sileo",
        "com.tigisoftware.filza",
        "ws.hbang.zebra",
        "com.saurik.Cydia",
        NULL
    };

    for (int i = 0; blocked[i]; i++) {
        if (strcasecmp(bundleId, blocked[i]) == 0) return true;
    }

    return false;
}
