#import "Prefs.h"

#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <stdio.h>
#import <string.h>

static NSDictionary *gPrefs;
static BOOL gAlwaysOff = YES;

static NSDictionary *KnightyDictFromPath(const char *path) {
    if (!path || !path[0]) return nil;
    NSString *nsPath = @(path);
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:nsPath];
    if ([d isKindOfClass:[NSDictionary class]] && d.count > 0) return d;
    return nil;
}

static NSDictionary *KnightyReadPlist(void) {
    static const char *kFixed[] = {
        "/var/mobile/Library/Preferences/com.rezi.knighty.plist",
        "/private/var/mobile/Library/Preferences/com.rezi.knighty.plist",
        "/var/jb/var/mobile/Library/Preferences/com.rezi.knighty.plist",
        "/var/jb/Library/Preferences/com.rezi.knighty.plist",
        NULL
    };
    for (int i = 0; kFixed[i]; i++) {
        NSDictionary *d = KnightyDictFromPath(kFixed[i]);
        if (d) return d;
    }

    Dl_info info = {0};
    if (dladdr((const void *)KnightyReadPlist, &info) && info.dli_fname) {
        char buf[512];
        const char *slash = strrchr(info.dli_fname, '/');
        if (slash) {
            /* .../usr/lib/TweakInject/Knighty.dylib → procursus root is 3 parents */
            size_t n = (size_t)(slash - info.dli_fname);
            if (n > 400) n = 400;
            memcpy(buf, info.dli_fname, n);
            buf[n] = 0;
            for (int up = 0; up < 3; up++) {
                char *cut = strrchr(buf, '/');
                if (!cut || cut == buf) break;
                *cut = 0;
            }
            strlcat(buf, "/var/mobile/Library/Preferences/com.rezi.knighty.plist", sizeof(buf));
            NSDictionary *d = KnightyDictFromPath(buf);
            if (d) return d;
        }
    }

    CFPreferencesAppSynchronize(CFSTR("com.rezi.knighty"));
    CFStringRef app = CFSTR("com.rezi.knighty");
    CFArrayRef keys = CFPreferencesCopyKeyList(app, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    if (!keys) return @{};
    CFDictionaryRef dict = CFPreferencesCopyMultiple(keys, app, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    CFRelease(keys);
    if (!dict) return @{};
    return CFBridgingRelease(dict);
}

static BOOL KnightyBool(NSString *key, BOOL fallback) {
    id value = gPrefs[key];
    if (!value || value == [NSNull null]) return fallback;
    return [value boolValue];
}

static BOOL KnightyAppIsSelected(NSString *bid) {
    if (bid.length == 0) return NO;
    id apps = gPrefs[@"enabledApplications"];
    if ([apps isKindOfClass:[NSArray class]]) {
        return [(NSArray *)apps containsObject:bid];
    }
    if ([apps isKindOfClass:[NSDictionary class]]) {
        id value = [(NSDictionary *)apps objectForKey:bid];
        return [value boolValue];
    }
    return NO;
}

void KnightyPrefsReload(void) {
    gPrefs = KnightyReadPlist() ?: @{};
}

static void KnightyPrefsNotify(CFNotificationCenterRef center, void *observer, CFStringRef name, const void *object, CFDictionaryRef userInfo) {
    KnightyPrefsReload();
}

void KnightyPrefsStart(void) {
    KnightyPrefsReload();
    CFNotificationCenterAddObserver(
        CFNotificationCenterGetDarwinNotifyCenter(),
        NULL,
        KnightyPrefsNotify,
        CFSTR("com.rezi.knighty/ReloadPrefs"),
        NULL,
        CFNotificationSuspensionBehaviorDeliverImmediately
    );
}

void KnightyPrefsSetAlwaysOff(bool off) {
    gAlwaysOff = off ? YES : NO;
}

bool KnightyIsActive(void) {
    if (gAlwaysOff) return false;
    if (!gPrefs) KnightyPrefsReload();
    if (!KnightyBool(@"enabled", YES)) return false;

    BOOL applyAll = KnightyBool(@"applyToAll", YES);
    if (gPrefs[@"applyToAll"] == nil && gPrefs[@"enabledApplications"] != nil) {
        applyAll = NO;
    }
    if (applyAll) return true;

    NSBundle *bundle = NSBundle.mainBundle;
    id raw = bundle ? [bundle bundleIdentifier] : nil;
    if (![raw isKindOfClass:[NSString class]]) return false;
    NSString *bid = (NSString *)raw;
    if (bid.length == 0) return false;
    return KnightyAppIsSelected(bid) ? true : false;
}

bool KnightyHideFS(void) {
    return KnightyIsActive() && KnightyBool(@"hideFilesystem", YES);
}

bool KnightyHideDyld(void) {
    return KnightyIsActive() && KnightyBool(@"hideDyld", YES);
}

bool KnightyHideURL(void) {
    return KnightyIsActive() && KnightyBool(@"hideURLSchemes", YES);
}

bool KnightyHidePorts(void) {
    return KnightyIsActive() && KnightyBool(@"hideFridaPorts", YES);
}

bool KnightyHideDebug(void) {
    return KnightyIsActive() && KnightyBool(@"hideDebugger", YES);
}

bool KnightyHideVPN(void) {
    return KnightyIsActive() && KnightyBool(@"hideVPN", NO);
}
