#import "HookUtil.h"
#import "Prefs.h"
#import "Rules.h"

#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <objc/runtime.h>
#import <strings.h>
#import <substrate.h>
#import <sys/proc.h>
#import <sys/sysctl.h>
#import <sys/types.h>
#import <unistd.h>

void KnightyInstallFSHooks(void);
void KnightyInstallDyldHooks(void);
void KnightyInstallNetHooks(void);
void KnightyInstallSyscallHooks(void);

@interface LSApplicationWorkspace : NSObject
+ (instancetype)defaultWorkspace;
- (BOOL)applicationIsInstalled:(NSString *)bundleIdentifier;
- (NSArray *)applicationsAvailableForHandlingURLScheme:(NSString *)urlScheme;
@end

static BOOL KnightyIsProtectedProcess(void) {
    const char *prog = getprogname();
    if (prog) {
        if (strcasecmp(prog, "SpringBoard") == 0) return YES;
        if (strcasecmp(prog, "Preferences") == 0) return YES;
        if (strcasestr(prog, "Sileo")) return YES;
        if (strcasestr(prog, "Filza")) return YES;
        if (strcasestr(prog, "Cydia")) return YES;
        if (strcasestr(prog, "frida")) return YES;
    }

    NSString *bid = NSBundle.mainBundle.bundleIdentifier ?: @"";
    if ([bid hasPrefix:@"com.apple."]) return YES;
    if ([bid hasPrefix:@"re.frida."]) return YES;
    static NSSet<NSString *> *skip = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        skip = [NSSet setWithArray:@[
            @"com.apple.springboard",
            @"com.apple.Preferences",
            @"org.coolstar.Sileo",
            @"org.coolstar.sileo",
            @"org.coolstar.SileoBeta",
            @"org.coolstar.SileoNightly",
            @"xyz.willy.Zebra",
            @"com.opa334.Dopamine",
            @"com.tigisoftware.Filza",
            @"com.saurik.Cydia",
            @"org.coolstar.SafeMode",
        ]];
    });
    return [skip containsObject:bid];
}

static BOOL KnightyHideURLIfNeeded(NSURL *url) {
    if (KnightyIsProtectedProcess() || !KnightyHideURL() || !url) return NO;
    NSString *scheme = url.scheme;
    return scheme.length && KnightyShouldHideURLScheme(scheme.UTF8String);
}

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;

static int replaced_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int rc = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);

    if (!KnightyHideDebug()) return rc;

    if (rc == 0 && oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc)) {
        if (namelen >= 4 &&
            name[0] == CTL_KERN &&
            name[1] == KERN_PROC &&
            name[2] == KERN_PROC_PID) {
            struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
            kp->kp_proc.p_flag &= ~(unsigned int)P_TRACED;
        }
    }

    return rc;
}

%group KnightyHooks

%hook NSFileManager

- (BOOL)fileExistsAtPath:(NSString *)path {
    if (KnightyIsProtectedProcess() || !KnightyHideFS()) return %orig;
    if (path && KnightyShouldHidePath(path.UTF8String)) return NO;
    return %orig;
}

- (BOOL)fileExistsAtPath:(NSString *)path isDirectory:(BOOL *)isDirectory {
    if (KnightyIsProtectedProcess() || !KnightyHideFS()) return %orig;
    if (path && KnightyShouldHidePath(path.UTF8String)) return NO;
    return %orig;
}

- (BOOL)isReadableFileAtPath:(NSString *)path {
    if (KnightyIsProtectedProcess() || !KnightyHideFS()) return %orig;
    if (path && KnightyShouldHidePath(path.UTF8String)) return NO;
    return %orig;
}

- (BOOL)isWritableFileAtPath:(NSString *)path {
    if (KnightyIsProtectedProcess() || !KnightyHideFS()) return %orig;
    if (path && KnightyShouldHidePath(path.UTF8String)) return NO;
    return %orig;
}

- (BOOL)isExecutableFileAtPath:(NSString *)path {
    if (KnightyIsProtectedProcess() || !KnightyHideFS()) return %orig;
    if (path && KnightyShouldHidePath(path.UTF8String)) return NO;
    return %orig;
}

- (NSDictionary *)attributesOfItemAtPath:(NSString *)path error:(NSError **)error {
    if (KnightyIsProtectedProcess() || !KnightyHideFS()) return %orig;
    if (path && KnightyShouldHidePath(path.UTF8String)) {
        if (error) {
            *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoSuchFileError userInfo:nil];
        }
        return nil;
    }
    return %orig;
}

- (NSArray<NSString *> *)contentsOfDirectoryAtPath:(NSString *)path error:(NSError **)error {
    NSArray<NSString *> *items = %orig;
    if (KnightyIsProtectedProcess() || !KnightyHideFS() || !items) return items;

    NSMutableArray<NSString *> *filtered = [NSMutableArray arrayWithCapacity:items.count];
    for (NSString *item in items) {
        NSString *full = [path stringByAppendingPathComponent:item];
        if (KnightyShouldHidePath(full.UTF8String)) continue;
        [filtered addObject:item];
    }
    return filtered;
}

%end

%hook UIApplication

- (BOOL)canOpenURL:(NSURL *)url {
    if (KnightyHideURLIfNeeded(url)) return NO;
    return %orig;
}

- (BOOL)_canOpenURL:(NSURL *)url publicURLsOnly:(BOOL)publicOnly {
    if (KnightyHideURLIfNeeded(url)) return NO;
    return %orig;
}

%end

%hook NEVPNConnection

- (NSInteger)status {
    if (!KnightyIsProtectedProcess() && KnightyHideVPN()) return 1;
    return %orig;
}

%end

%hook LSApplicationWorkspace

- (BOOL)applicationIsInstalled:(NSString *)bundleIdentifier {
    if (!KnightyIsProtectedProcess() && KnightyHideURL() &&
        bundleIdentifier.length && KnightyShouldHideBundleId(bundleIdentifier.UTF8String)) {
        return NO;
    }
    return %orig;
}

- (NSArray *)applicationsAvailableForHandlingURLScheme:(NSString *)urlScheme {
    if (!KnightyIsProtectedProcess() && KnightyHideURL() &&
        urlScheme.length && KnightyShouldHideURLScheme(urlScheme.UTF8String)) {
        return @[];
    }
    return %orig;
}

%end

%end

static Boolean (*orig_LSCanOpenURL)(CFURLRef) = NULL;

static Boolean replaced_LSCanOpenURL(CFURLRef url) {
    if (url && KnightyHideURL()) {
        CFStringRef scheme = CFURLCopyScheme(url);
        if (scheme) {
            char buf[64] = {0};
            Boolean ok = CFStringGetCString(scheme, buf, sizeof(buf), kCFStringEncodingUTF8);
            CFRelease(scheme);
            if (ok && KnightyShouldHideURLScheme(buf)) return 0;
        }
    }
    return orig_LSCanOpenURL ? orig_LSCanOpenURL(url) : 0;
}

static void KnightyPreloadAltList(void) {
    if (objc_getClass("ATLApplicationListMultiSelectionController")) return;

    NSMutableArray<NSString *> *candidates = [NSMutableArray array];
    NSArray<NSString *> *rel = @[
        @"Library/Frameworks/AltList.framework/AltList",
        @"Library/PreferenceBundles/AltList.bundle/AltList",
    ];
    NSArray<NSString *> *roots = @[
        @"/var/jb",
        @"",
    ];
    for (NSString *root in roots) {
        for (NSString *r in rel) {
            NSString *path = root.length ? [root stringByAppendingPathComponent:r] : [@"/" stringByAppendingString:r];
            [candidates addObject:path];
        }
    }

    Dl_info info = {0};
    if (dladdr((const void *)KnightyPreloadAltList, &info) && info.dli_fname) {
        NSString *dylib = @(info.dli_fname);
        NSString *procursus = dylib.stringByDeletingLastPathComponent.stringByDeletingLastPathComponent.stringByDeletingLastPathComponent;
        for (NSString *r in rel) {
            [candidates addObject:[procursus stringByAppendingPathComponent:r]];
        }
    }

    for (NSString *path in candidates) {
        if (dlopen(path.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL)) return;
    }
}

%ctor {
    @autoreleasepool {
        const char *prog = getprogname();
        if (prog && strcasecmp(prog, "SpringBoard") == 0) return;

        NSString *bid = NSBundle.mainBundle.bundleIdentifier ?: @"";
        BOOL isPreferences = (prog && strcasecmp(prog, "Preferences") == 0) ||
                             [bid isEqualToString:@"com.apple.Preferences"];
        if (isPreferences) {
            KnightyPreloadAltList();
            return;
        }

        if (KnightyIsProtectedProcess()) return;
        KnightyPrefsSetAlwaysOff(false);
        KnightyPrefsStart();
        KnightyInstallFSHooks();
        KnightyInstallSyscallHooks();
        KnightyInstallDyldHooks();
        KnightyInstallNetHooks();
        KnightyHookUnique("sysctl", (void *)replaced_sysctl, (void **)&orig_sysctl);
        KnightyHookUnique("_LSCanOpenURL", (void *)replaced_LSCanOpenURL, (void **)&orig_LSCanOpenURL);
        KnightyHookUnique("LSCanOpenURL", (void *)replaced_LSCanOpenURL, (void **)&orig_LSCanOpenURL);
        KnightyRegisterDlsym("_LSCanOpenURL", (void *)replaced_LSCanOpenURL);
        KnightyInstallDlsymHook();
        %init(KnightyHooks);
    }
}
