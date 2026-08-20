#import "Prefs.h"
#import "Rules.h"

#import <dlfcn.h>
#import <mach/mach.h>
#import <mach/task_info.h>
#import <mach-o/dyld.h>
#import <mach-o/dyld_images.h>
#import <string.h>
#import <substrate.h>

static const char *kKnightySafeDylibName = "/usr/lib/libobjc.A.dylib";

static const char *(*orig__dyld_get_image_name)(uint32_t) = NULL;
static int (*orig_dladdr)(const void *, Dl_info *) = NULL;
static kern_return_t (*orig_task_info)(task_name_t, task_flavor_t, task_info_t, mach_msg_type_number_t *) = NULL;

static void KnightyScrubImageArray(struct dyld_image_info *array, uint32_t count) {
    if (!array || count == 0) return;
    for (uint32_t i = 0; i < count; i++) {
        const char *path = array[i].imageFilePath;
        if (path && KnightyShouldHideDylibPath(path)) {
            array[i].imageFilePath = kKnightySafeDylibName;
        }
    }
}

static void KnightyScrubDyldInfosFromAddr(mach_vm_address_t addr) {
    struct dyld_all_image_infos *infos = (struct dyld_all_image_infos *)(uintptr_t)addr;
    if (!infos || !infos->infoArray || infos->infoArrayCount == 0) return;
    KnightyScrubImageArray((struct dyld_image_info *)infos->infoArray, infos->infoArrayCount);
}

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
    MSHookFunction((void *)_dyld_get_image_name, (void *)replaced__dyld_get_image_name, (void **)&orig__dyld_get_image_name);
    MSHookFunction((void *)dladdr, (void *)replaced_dladdr, (void **)&orig_dladdr);
    MSHookFunction((void *)task_info, (void *)replaced_task_info, (void **)&orig_task_info);
    KnightyScrubDyldInfos();
}
