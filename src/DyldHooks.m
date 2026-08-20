#import "HookUtil.h"
#import "Prefs.h"
#import "Rules.h"

#import <dlfcn.h>
#import <string.h>
#import <substrate.h>

static const char *kKnightySafeDylibName = "/usr/lib/libobjc.A.dylib";

static const char *(*orig__dyld_get_image_name)(uint32_t) = NULL;
static int (*orig_dladdr)(const void *, Dl_info *) = NULL;

static const char *replaced__dyld_get_image_name(uint32_t image_index) {
    const char *name = orig__dyld_get_image_name ? orig__dyld_get_image_name(image_index) : NULL;
    if (name && KnightyHideDyld() && KnightyShouldHideDylibPath(name)) {
        return kKnightySafeDylibName;
    }
    return name;
}

static int replaced_dladdr(const void *addr, Dl_info *info) {
    int rc = orig_dladdr ? orig_dladdr(addr, info) : 0;
    if (rc != 0 && info && info->dli_fname && KnightyHideDyld() && KnightyShouldHideDylibPath(info->dli_fname)) {
        info->dli_fname = kKnightySafeDylibName;
    }
    return rc;
}

void KnightyInstallDyldHooks(void) {
    KnightyHookUnique("_dyld_get_image_name", (void *)replaced__dyld_get_image_name, (void **)&orig__dyld_get_image_name);
    KnightyHookUnique("dladdr", (void *)replaced_dladdr, (void **)&orig_dladdr);

    KnightyRegisterDlsym("_dyld_get_image_name", (void *)replaced__dyld_get_image_name);
    KnightyRegisterDlsym("dladdr", (void *)replaced_dladdr);
}
