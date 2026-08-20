#import "HookUtil.h"
#import "Prefs.h"
#import "Rules.h"

#import <dlfcn.h>
#import <mach/mach.h>
#import <mach/task_info.h>
#import <mach-o/dyld.h>
#import <mach-o/dyld_images.h>
#import <objc/runtime.h>
#import <os/lock.h>
#import <stdlib.h>
#import <string.h>
#import <substrate.h>

static uint32_t (*orig__dyld_image_count)(void) = NULL;
static const char *(*orig__dyld_get_image_name)(uint32_t) = NULL;
static const struct mach_header *(*orig__dyld_get_image_header)(uint32_t) = NULL;
static intptr_t (*orig__dyld_get_image_vmaddr_slide)(uint32_t) = NULL;
static int (*orig_dladdr)(const void *, Dl_info *) = NULL;
static kern_return_t (*orig_task_info)(task_name_t, task_flavor_t, task_info_t, mach_msg_type_number_t *) = NULL;
static void (*orig__dyld_register_func_for_add_image)(void (*)(const struct mach_header *, intptr_t)) = NULL;
static void (*orig__dyld_register_func_for_remove_image)(void (*)(const struct mach_header *, intptr_t)) = NULL;
static const char *(*orig_dyld_image_path_containing_address)(const void *) = NULL;
static const struct dyld_all_image_infos *(*orig__dyld_get_all_image_infos)(void) = NULL;
static char *(*orig_getenv)(const char *) = NULL;
static char ***(*orig_NSGetEnviron)(void) = NULL;
static const char **(*orig_objc_copyImageNames)(unsigned int *) = NULL;
static const char *(*orig_class_getImageName)(Class) = NULL;
static const char **(*orig_objc_copyClassNamesForImage)(const char *, unsigned int *) = NULL;
static void *(*orig_dlopen)(const char *, int) = NULL;

#define kKnightyMaxAddCbs 16
#define kKnightyMaxFakeImages 512
#define kKnightyFakeInfosCap 8192

static void (*gAddCbs[kKnightyMaxAddCbs])(const struct mach_header *, intptr_t);
static int gAddN = 0;
static void (*gRemCbs[kKnightyMaxAddCbs])(const struct mach_header *, intptr_t);
static int gRemN = 0;

static os_unfair_lock gFakeLock = OS_UNFAIR_LOCK_INIT;
static uint8_t gFakeInfosStorage[kKnightyFakeInfosCap];
static struct dyld_image_info gFakeImages[kKnightyMaxFakeImages];

static bool KnightyRealIndexHidden(uint32_t realIndex) {
    if (!orig__dyld_get_image_name || !KnightyHideDyld()) return false;
    const char *name = orig__dyld_get_image_name(realIndex);
    if (!name || !name[0]) return true;
    return KnightyShouldHideDylibPath(name);
}

static uint32_t KnightyMapVisibleToReal(uint32_t visible) {
    if (!orig__dyld_image_count || !orig__dyld_get_image_name) return visible;
    uint32_t n = orig__dyld_image_count();
    uint32_t seen = 0;
    for (uint32_t real = 0; real < n; real++) {
        if (KnightyRealIndexHidden(real)) continue;
        if (seen == visible) return real;
        seen++;
    }
    return visible;
}

static uint32_t replaced__dyld_image_count(void) {
    if (!orig__dyld_image_count) return 0;
    uint32_t n = orig__dyld_image_count();
    if (!KnightyHideDyld()) return n;
    uint32_t vis = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (!KnightyRealIndexHidden(i)) vis++;
    }
    return vis;
}

static const char *replaced__dyld_get_image_name(uint32_t image_index) {
    if (!orig__dyld_get_image_name) return NULL;
    if (!KnightyHideDyld()) return orig__dyld_get_image_name(image_index);
    return orig__dyld_get_image_name(KnightyMapVisibleToReal(image_index));
}

static const struct mach_header *replaced__dyld_get_image_header(uint32_t image_index) {
    if (!orig__dyld_get_image_header) return NULL;
    if (!KnightyHideDyld()) return orig__dyld_get_image_header(image_index);
    return orig__dyld_get_image_header(KnightyMapVisibleToReal(image_index));
}

static intptr_t replaced__dyld_get_image_vmaddr_slide(uint32_t image_index) {
    if (!orig__dyld_get_image_vmaddr_slide) return 0;
    if (!KnightyHideDyld()) return orig__dyld_get_image_vmaddr_slide(image_index);
    return orig__dyld_get_image_vmaddr_slide(KnightyMapVisibleToReal(image_index));
}

static int replaced_dladdr(const void *addr, Dl_info *info) {
    int rc = orig_dladdr ? orig_dladdr(addr, info) : 0;
    if (rc != 0 && info && KnightyHideDyld()) {
        if (!info->dli_fname || !info->dli_fname[0] || KnightyShouldHideDylibPath(info->dli_fname)) {
            info->dli_fname = "/usr/lib/libobjc.A.dylib";
        }
    }
    return rc;
}

static uint32_t KnightyFillFakeImages(void) {
    uint32_t vis = 0;
    if (!orig__dyld_image_count || !orig__dyld_get_image_name || !orig__dyld_get_image_header) return 0;
    uint32_t n = orig__dyld_image_count();
    for (uint32_t i = 0; i < n && vis < kKnightyMaxFakeImages; i++) {
        if (KnightyRealIndexHidden(i)) continue;
        const char *name = orig__dyld_get_image_name(i);
        gFakeImages[vis].imageFilePath = name && name[0] ? name : "/usr/lib/libSystem.B.dylib";
        gFakeImages[vis].imageLoadAddress = orig__dyld_get_image_header(i);
        gFakeImages[vis].imageFileModDate = 0;
        vis++;
    }
    return vis;
}

static struct dyld_all_image_infos *KnightyFakeInfosPtr(const struct dyld_all_image_infos *real, size_t sz) {
    uint32_t vis = KnightyFillFakeImages();
    if (real && sz >= sizeof(struct dyld_all_image_infos) && sz <= sizeof(gFakeInfosStorage)) {
        memcpy(gFakeInfosStorage, real, sz);
    } else if (real && sz > sizeof(gFakeInfosStorage)) {
        memcpy(gFakeInfosStorage, real, sizeof(gFakeInfosStorage));
    } else {
        memset(gFakeInfosStorage, 0, sizeof(struct dyld_all_image_infos));
    }
    struct dyld_all_image_infos *fake = (struct dyld_all_image_infos *)gFakeInfosStorage;
    fake->infoArray = gFakeImages;
    fake->infoArrayCount = vis;
    if (fake->version < 1) fake->version = 1;
    return fake;
}

static const char *replaced_dyld_image_path_containing_address(const void *addr) {
    const char *name = orig_dyld_image_path_containing_address ? orig_dyld_image_path_containing_address(addr) : NULL;
    if (name && KnightyHideDyld() && KnightyShouldHideDylibPath(name)) {
        return "/usr/lib/libobjc.A.dylib";
    }
    return name;
}

static kern_return_t replaced_task_info(task_name_t target, task_flavor_t flavor, task_info_t info, mach_msg_type_number_t *count) {
    kern_return_t kr = orig_task_info ? orig_task_info(target, flavor, info, count) : KERN_FAILURE;
    if (kr != KERN_SUCCESS || flavor != TASK_DYLD_INFO || !KnightyHideDyld() || !info) return kr;

    task_dyld_info_t dyld = (task_dyld_info_t)info;
    uintptr_t addr = (uintptr_t)dyld->all_image_info_addr;
    size_t sz = (size_t)dyld->all_image_info_size;
    os_unfair_lock_lock(&gFakeLock);
    struct dyld_all_image_infos *fake = KnightyFakeInfosPtr(
        addr ? (const struct dyld_all_image_infos *)addr : NULL,
        sz
    );
    dyld->all_image_info_addr = (mach_vm_address_t)(uintptr_t)fake;
    os_unfair_lock_unlock(&gFakeLock);
    return kr;
}

static const struct dyld_all_image_infos *replaced__dyld_get_all_image_infos(void) {
    const struct dyld_all_image_infos *real = orig__dyld_get_all_image_infos ? orig__dyld_get_all_image_infos() : NULL;
    if (!KnightyHideDyld()) return real;
    os_unfair_lock_lock(&gFakeLock);
    struct dyld_all_image_infos *fake = KnightyFakeInfosPtr(real, real ? sizeof(*real) : 0);
    os_unfair_lock_unlock(&gFakeLock);
    return fake;
}

static bool KnightyIsDyldEnvName(const char *name) {
    if (!name || !name[0]) return false;
    if (strncmp(name, "DYLD_", 5) == 0) return true;
    if (strcmp(name, "_MSSafeMode") == 0) return true;
    return false;
}

static char *replaced_getenv(const char *name) {
    if (KnightyHideDyld() && KnightyIsDyldEnvName(name)) return NULL;
    return orig_getenv ? orig_getenv(name) : NULL;
}

static char **gEnvCopy = NULL;
static char **gEnvHolder = NULL;
static int gEnvCap = 0;

static char ***replaced_NSGetEnviron(void) {
    char ***realp = orig_NSGetEnviron ? orig_NSGetEnviron() : NULL;
    if (!realp || !*realp || !KnightyHideDyld()) return realp;
    char **real = *realp;
    int n = 0;
    while (real[n]) n++;
    if (n + 1 > gEnvCap) {
        char **neu = (char **)realloc(gEnvCopy, sizeof(char *) * (size_t)(n + 1));
        if (!neu) return realp;
        gEnvCopy = neu;
        gEnvCap = n + 1;
    }
    int j = 0;
    for (int i = 0; i < n; i++) {
        if (real[i] && strncmp(real[i], "DYLD_", 5) == 0) continue;
        if (real[i] && strncmp(real[i], "_MSSafeMode=", 12) == 0) continue;
        gEnvCopy[j++] = real[i];
    }
    gEnvCopy[j] = NULL;
    gEnvHolder = gEnvCopy;
    return &gEnvHolder;
}

static const char **replaced_objc_copyImageNames(unsigned int *outCount) {
    unsigned int n = 0;
    const char **names = orig_objc_copyImageNames ? orig_objc_copyImageNames(&n) : NULL;
    if (!names) {
        if (outCount) *outCount = 0;
        return names;
    }
    if (!KnightyHideDyld()) {
        if (outCount) *outCount = n;
        return names;
    }
    unsigned int vis = 0;
    for (unsigned int i = 0; i < n; i++) {
        if (names[i] && KnightyShouldHideDylibPath(names[i])) continue;
        vis++;
    }
    const char **out = (const char **)malloc(sizeof(char *) * (vis + 1));
    if (!out) {
        if (outCount) *outCount = n;
        return names;
    }
    unsigned int j = 0;
    for (unsigned int i = 0; i < n; i++) {
        if (names[i] && KnightyShouldHideDylibPath(names[i])) continue;
        out[j++] = names[i];
    }
    out[j] = NULL;
    if (outCount) *outCount = j;
    free((void *)names);
    return out;
}

static const char *replaced_class_getImageName(Class cls) {
    const char *n = orig_class_getImageName ? orig_class_getImageName(cls) : NULL;
    if (n && KnightyHideDyld() && KnightyShouldHideDylibPath(n)) return "/usr/lib/libobjc.A.dylib";
    return n;
}

static const char **replaced_objc_copyClassNamesForImage(const char *image, unsigned int *outCount) {
    if (KnightyHideDyld() && image && KnightyShouldHideDylibPath(image)) {
        if (outCount) *outCount = 0;
        const char **empty = (const char **)malloc(sizeof(char *));
        if (empty) empty[0] = NULL;
        return empty;
    }
    return orig_objc_copyClassNamesForImage ? orig_objc_copyClassNamesForImage(image, outCount) : NULL;
}

static void *replaced_dlopen(const char *path, int mode) {
    if (path && KnightyHideDyld() && (KnightyShouldHidePath(path) || KnightyShouldHideDylibPath(path))) {
        return NULL;
    }
    return orig_dlopen ? orig_dlopen(path, mode) : NULL;
}

static bool KnightyHeaderIsHidden(const struct mach_header *mh) {
    if (!mh || !KnightyHideDyld() || !orig__dyld_get_image_header || !orig__dyld_get_image_name) return false;
    uint32_t n = orig__dyld_image_count ? orig__dyld_image_count() : 0;
    for (uint32_t i = 0; i < n; i++) {
        if (orig__dyld_get_image_header(i) == mh) {
            const char *name = orig__dyld_get_image_name(i);
            return name && KnightyShouldHideDylibPath(name);
        }
    }
    return false;
}

static void KnightyFwdAdd(const struct mach_header *mh, intptr_t slide) {
    if (KnightyHeaderIsHidden(mh)) return;
    for (int i = 0; i < gAddN; i++) {
        if (gAddCbs[i]) gAddCbs[i](mh, slide);
    }
}

static void KnightyFwdRem(const struct mach_header *mh, intptr_t slide) {
    if (KnightyHeaderIsHidden(mh)) return;
    for (int i = 0; i < gRemN; i++) {
        if (gRemCbs[i]) gRemCbs[i](mh, slide);
    }
}

static void replaced__dyld_register_func_for_add_image(void (*fn)(const struct mach_header *, intptr_t)) {
    if (!fn) return;
    if (gAddN < kKnightyMaxAddCbs) gAddCbs[gAddN++] = fn;
    if (!orig__dyld_image_count || !orig__dyld_get_image_header || !orig__dyld_get_image_vmaddr_slide) {
        if (orig__dyld_register_func_for_add_image) orig__dyld_register_func_for_add_image(fn);
        return;
    }
    uint32_t n = orig__dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        if (KnightyRealIndexHidden(i)) continue;
        const struct mach_header *mh = orig__dyld_get_image_header(i);
        if (mh) fn(mh, orig__dyld_get_image_vmaddr_slide(i));
    }
}

static void replaced__dyld_register_func_for_remove_image(void (*fn)(const struct mach_header *, intptr_t)) {
    if (!fn) return;
    if (gRemN < kKnightyMaxAddCbs) gRemCbs[gRemN++] = fn;
}

void KnightyInstallDyldHooks(void) {
    KnightyHookUnique("_dyld_image_count", (void *)replaced__dyld_image_count, (void **)&orig__dyld_image_count);
    KnightyHookUnique("_dyld_get_image_name", (void *)replaced__dyld_get_image_name, (void **)&orig__dyld_get_image_name);
    KnightyHookUnique("_dyld_get_image_header", (void *)replaced__dyld_get_image_header, (void **)&orig__dyld_get_image_header);
    KnightyHookUnique("_dyld_get_image_vmaddr_slide", (void *)replaced__dyld_get_image_vmaddr_slide, (void **)&orig__dyld_get_image_vmaddr_slide);
    KnightyHookUnique("dladdr", (void *)replaced_dladdr, (void **)&orig_dladdr);
    KnightyHookUnique("task_info", (void *)replaced_task_info, (void **)&orig_task_info);
    KnightyHookUnique("dyld_image_path_containing_address", (void *)replaced_dyld_image_path_containing_address, (void **)&orig_dyld_image_path_containing_address);
    KnightyHookUnique("_dyld_register_func_for_add_image", (void *)replaced__dyld_register_func_for_add_image, (void **)&orig__dyld_register_func_for_add_image);
    KnightyHookUnique("_dyld_register_func_for_remove_image", (void *)replaced__dyld_register_func_for_remove_image, (void **)&orig__dyld_register_func_for_remove_image);
    KnightyHookUnique("_dyld_get_all_image_infos", (void *)replaced__dyld_get_all_image_infos, (void **)&orig__dyld_get_all_image_infos);
    KnightyHookUnique("getenv", (void *)replaced_getenv, (void **)&orig_getenv);
    KnightyHookUnique("_NSGetEnviron", (void *)replaced_NSGetEnviron, (void **)&orig_NSGetEnviron);
    KnightyHookUnique("objc_copyImageNames", (void *)replaced_objc_copyImageNames, (void **)&orig_objc_copyImageNames);
    KnightyHookUnique("class_getImageName", (void *)replaced_class_getImageName, (void **)&orig_class_getImageName);
    KnightyHookUnique("objc_copyClassNamesForImage", (void *)replaced_objc_copyClassNamesForImage, (void **)&orig_objc_copyClassNamesForImage);
    KnightyHookUnique("dlopen", (void *)replaced_dlopen, (void **)&orig_dlopen);

    KnightyRegisterDlsym("_dyld_image_count", (void *)replaced__dyld_image_count);
    KnightyRegisterDlsym("_dyld_get_image_name", (void *)replaced__dyld_get_image_name);
    KnightyRegisterDlsym("_dyld_get_image_header", (void *)replaced__dyld_get_image_header);
    KnightyRegisterDlsym("_dyld_get_image_vmaddr_slide", (void *)replaced__dyld_get_image_vmaddr_slide);
    KnightyRegisterDlsym("dladdr", (void *)replaced_dladdr);
    KnightyRegisterDlsym("task_info", (void *)replaced_task_info);
    KnightyRegisterDlsym("dyld_image_path_containing_address", (void *)replaced_dyld_image_path_containing_address);
    KnightyRegisterDlsym("_dyld_register_func_for_add_image", (void *)replaced__dyld_register_func_for_add_image);
    KnightyRegisterDlsym("_dyld_register_func_for_remove_image", (void *)replaced__dyld_register_func_for_remove_image);
    KnightyRegisterDlsym("_dyld_get_all_image_infos", (void *)replaced__dyld_get_all_image_infos);
    KnightyRegisterDlsym("getenv", (void *)replaced_getenv);
    KnightyRegisterDlsym("objc_copyImageNames", (void *)replaced_objc_copyImageNames);
    KnightyRegisterDlsym("class_getImageName", (void *)replaced_class_getImageName);
    KnightyRegisterDlsym("objc_copyClassNamesForImage", (void *)replaced_objc_copyClassNamesForImage);
    KnightyRegisterDlsym("dlopen", (void *)replaced_dlopen);

    if (orig__dyld_register_func_for_add_image) orig__dyld_register_func_for_add_image(KnightyFwdAdd);
    if (orig__dyld_register_func_for_remove_image) orig__dyld_register_func_for_remove_image(KnightyFwdRem);
}
