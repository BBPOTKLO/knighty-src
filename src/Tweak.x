#import "Rules.h"

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <substrate.h>
#import <sys/proc.h>
#import <sys/sysctl.h>
#import <sys/types.h>

void KnightyInstallFSHooks(void);
void KnightyInstallDyldHooks(void);
void KnightyInstallNetHooks(void);

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;

static int replaced_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int rc = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);

    /* Hide P_TRACED when anti-debug reads kinfo_proc (Frida attach) */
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

%hook NSFileManager

- (BOOL)fileExistsAtPath:(NSString *)path {
    if (path && KnightyShouldHidePath(path.UTF8String)) return NO;
    return %orig;
}

- (BOOL)fileExistsAtPath:(NSString *)path isDirectory:(BOOL *)isDirectory {
    if (path && KnightyShouldHidePath(path.UTF8String)) return NO;
    return %orig;
}

- (NSArray<NSString *> *)contentsOfDirectoryAtPath:(NSString *)path error:(NSError **)error {
    NSArray<NSString *> *items = %orig;
    if (!items) return items;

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
    NSString *scheme = url.scheme;
    if (scheme.length && KnightyShouldHideURLScheme(scheme.UTF8String)) {
        return NO;
    }
    return %orig;
}

%end

static BOOL KnightyShouldSkipProcess(void) {
    NSString *bid = NSBundle.mainBundle.bundleIdentifier ?: @"";
    if ([bid hasPrefix:@"com.apple."]) return YES;

    static NSSet<NSString *> *skip = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        skip = [NSSet setWithArray:@[
            @"org.coolstar.Sileo",
            @"org.coolstar.sileo",
            @"xyz.willy.Zebra",
            @"com.opa334.Dopamine",
            @"com.tigisoftware.Filza",
            @"com.saurik.Cydia",
            @"org.coolstar.SafeMode",
        ]];
    });
    return [skip containsObject:bid];
}

%ctor {
    @autoreleasepool {
        if (KnightyShouldSkipProcess()) return;
        KnightyInstallFSHooks();
        KnightyInstallDyldHooks();
        KnightyInstallNetHooks();
        MSHookFunction((void *)sysctl, (void *)replaced_sysctl, (void **)&orig_sysctl);
    }
}
