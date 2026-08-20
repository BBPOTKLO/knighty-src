#import "Prefs.h"

#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>

static NSDictionary *gPrefs;
static BOOL gAlwaysOff = YES;

static NSDictionary *KnightyReadPlist(void) {
    NSArray<NSString *> *paths = @[
        @"/var/mobile/Library/Preferences/com.rezi.knighty.plist",
        @"/private/var/mobile/Library/Preferences/com.rezi.knighty.plist",
        @"/var/jb/var/mobile/Library/Preferences/com.rezi.knighty.plist",
    ];
    for (NSString *path in paths) {
        NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:path];
        if ([d isKindOfClass:[NSDictionary class]] && d.count > 0) {
            return d;
        }
    }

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

    if (KnightyBool(@"applyToAll", YES)) return true;

    NSString *bid = NSBundle.mainBundle.bundleIdentifier ?: @"";
    if (bid.length == 0) return true;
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
    return KnightyIsActive() && KnightyBool(@"hideVPN", YES);
}
