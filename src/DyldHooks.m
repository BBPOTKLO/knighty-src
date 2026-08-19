#import "Prefs.h"
#import "Rules.h"

#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <string.h>
#import <substrate.h>

static const char *kKnightySafeDylibName = "/usr/lib/libobjc.A.dylib";

static const char *(*orig__dyld_get_image_name)(uint32_t) = NULL;
static int (*orig_dladdr)(const void *, Dl_info *) = NULL;

static const char *replaced__dyld_get_image_name(uint32_t image_index) {
    const char *name = orig__dyld_get_image_name(image_index);
    if (name && KnightyHideDyld() && KnightyShouldHideDylibPath(name)) {
        return kKnightySafeDylibName;
    }
    return name;
}

static int replaced_dladdr(const void *addr, Dl_info *info) {
    int rc = orig_dladdr(addr, info);
    if (rc != 0 && info && info->dli_fname && KnightyHideDyld() && KnightyShouldHideDylibPath(info->dli_fname)) {
        info->dli_fname = kKnightySafeDylibName;
    }
    return rc;
}

void KnightyInstallDyldHooks(void) {
    MSHookFunction((void *)_dyld_get_image_name, (void *)replaced__dyld_get_image_name, (void **)&orig__dyld_get_image_name);
    MSHookFunction((void *)dladdr, (void *)replaced_dladdr, (void **)&orig_dladdr);
}
