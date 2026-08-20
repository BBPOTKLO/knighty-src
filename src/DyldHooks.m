#import "HookUtil.h"
#import "Prefs.h"
#import "Rules.h"

#import <dlfcn.h>
#import <mach/mach.h>
#import <mach/task_info.h>
#import <mach-o/dyld.h>
#import <mach-o/dyld_images.h>
#import <string.h>
#import <substrate.h>

static uint32_t (*orig__dyld_image_count)(void) = NULL;
static const char *(*orig__dyld_get_image_name)(uint32_t) = NULL;
static const struct mach_header *(*orig__dyld_get_image_header)(uint32_t) = NULL;
static intptr_t (*orig__dyld_get_image_vmaddr_slide)(uint32_t) = NULL;
static int (*orig_dladdr)(const void *, Dl_info *) = NULL;
static kern_return_t (*orig_task_info)(task_name_t, task_flavor_t, task_info_t, mach_msg_type_number_t *) = NULL;

static bool KnightyRealIndexHidden(uint32_t realIndex) {
    if (!orig__dyld_get_image_name || !KnightyHideDyld()) return false;
    const char *name = orig__dyld_get_image_name(realIndex);
    return name && KnightyShouldHideDylibPath(name);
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
    int rc = orig_dladdr(addr, info);
    if (rc != 0 && info && info->dli_fname && KnightyHideDyld() && KnightyShouldHideDylibPath(info->dli_fname)) {
        info->dli_fname = "/usr/lib/libobjc.A.dylib";
    }
    return rc;
}

static void KnightyScrubImageArray(struct dyld_image_info *array, uint32_t count) {
    if (!array || count == 0) return;
    for (uint32_t i = 0; i < count; i++) {
        const char *path = array[i].imageFilePath;
        if (path && KnightyShouldHideDylibPath(path)) {
            array[i].imageFilePath = "/usr/lib/libobjc.A.dylib";
        }
    }
}

static void KnightyScrubDyldInfosFromAddr(mach_vm_address_t addr) {
    struct dyld_all_image_infos *infos = (struct dyld_all_image_infos *)(uintptr_t)addr;
    if (!infos || !infos->infoArray || infos->infoArrayCount == 0) return;
    KnightyScrubImageArray((struct dyld_image_info *)infos->infoArray, infos->infoArrayCount);
}

static void KnightyScrubDyldInfos(void) {
    if (!KnightyHideDyld() || !orig_task_info) return;
    task_dyld_info_data_t dyld_info;
    mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
    if (orig_task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&dyld_info, &count) != KERN_SUCCESS) {
        return;
    }
    KnightyScrubDyldInfosFromAddr(dyld_info.all_image_info_addr);
}

static kern_return_t replaced_task_info(task_name_t target, task_flavor_t flavor, task_info_t info, mach_msg_type_number_t *count) {
    kern_return_t kr = orig_task_info(target, flavor, info, count);
    if (kr != KERN_SUCCESS || flavor != TASK_DYLD_INFO || !KnightyHideDyld() || !info) return kr;
    task_dyld_info_t dyld = (task_dyld_info_t)info;
    KnightyScrubDyldInfosFromAddr(dyld->all_image_info_addr);
    return kr;
}

void KnightyInstallDyldHooks(void) {
    KnightyHookUnique("_dyld_image_count", (void *)replaced__dyld_image_count, (void **)&orig__dyld_image_count);
    KnightyHookUnique("_dyld_get_image_name", (void *)replaced__dyld_get_image_name, (void **)&orig__dyld_get_image_name);
    KnightyHookUnique("_dyld_get_image_header", (void *)replaced__dyld_get_image_header, (void **)&orig__dyld_get_image_header);
    KnightyHookUnique("_dyld_get_image_vmaddr_slide", (void *)replaced__dyld_get_image_vmaddr_slide, (void **)&orig__dyld_get_image_vmaddr_slide);
    KnightyHookUnique("dladdr", (void *)replaced_dladdr, (void **)&orig_dladdr);
    KnightyHookUnique("task_info", (void *)replaced_task_info, (void **)&orig_task_info);

    KnightyRegisterDlsym("_dyld_image_count", (void *)replaced__dyld_image_count);
    KnightyRegisterDlsym("_dyld_get_image_name", (void *)replaced__dyld_get_image_name);
    KnightyRegisterDlsym("_dyld_get_image_header", (void *)replaced__dyld_get_image_header);
    KnightyRegisterDlsym("_dyld_get_image_vmaddr_slide", (void *)replaced__dyld_get_image_vmaddr_slide);
    KnightyRegisterDlsym("dladdr", (void *)replaced_dladdr);
    KnightyRegisterDlsym("task_info", (void *)replaced_task_info);

    KnightyScrubDyldInfos();
}
