#import "Prefs.h"
#import "Rules.h"

#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <stdarg.h>
#import <stdbool.h>
#import <stdio.h>
#import <string.h>
#import <substrate.h>
#import <sys/attr.h>
#import <sys/mount.h>
#import <sys/stat.h>
#import <unistd.h>

static void KnightyMarkMissing(void) {
    errno = ENOENT;
}

static int (*orig_stat)(const char *, struct stat *) = NULL;
static int (*orig_lstat)(const char *, struct stat *) = NULL;
static int (*orig_fstatat)(int, const char *, struct stat *, int) = NULL;
static int (*orig_access)(const char *, int) = NULL;
static int (*orig_faccessat)(int, const char *, int, int) = NULL;
static int (*orig_open)(const char *, int, ...) = NULL;
static int (*orig_openat)(int, const char *, int, ...) = NULL;
static FILE *(*orig_fopen)(const char *, const char *) = NULL;
static ssize_t (*orig_readlink)(const char *, char *, size_t) = NULL;
static char *(*orig_realpath)(const char *, char *) = NULL;

static int replaced_stat(const char *path, struct stat *sb) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return -1;
    }
    return orig_stat(path, sb);
}

static int replaced_lstat(const char *path, struct stat *sb) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return -1;
    }
    return orig_lstat(path, sb);
}

static int replaced_fstatat(int dirfd, const char *path, struct stat *sb, int flags) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return -1;
    }
    return orig_fstatat(dirfd, path, sb, flags);
}

static int replaced_access(const char *path, int mode) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return -1;
    }
    return orig_access(path, mode);
}

static int replaced_faccessat(int dirfd, const char *path, int mode, int flags) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return -1;
    }
    return orig_faccessat(dirfd, path, mode, flags);
}

static int replaced_open(const char *path, int flags, ...) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return -1;
    }

    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode = (mode_t)va_arg(args, int);
        va_end(args);
        return orig_open(path, flags, mode);
    }

    return orig_open(path, flags);
}

static int replaced_openat(int dirfd, const char *path, int flags, ...) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return -1;
    }

    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode = (mode_t)va_arg(args, int);
        va_end(args);
        return orig_openat(dirfd, path, flags, mode);
    }

    return orig_openat(dirfd, path, flags);
}

static FILE *replaced_fopen(const char *path, const char *mode) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return NULL;
    }
    return orig_fopen(path, mode);
}

static ssize_t replaced_readlink(const char *path, char *buf, size_t bufsize) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return -1;
    }

    ssize_t n = orig_readlink(path, buf, bufsize);
    if (n > 0 && buf) {
        buf[n] = '\0';
        if (KnightyHideFS() && KnightyShouldHidePath(buf)) {
            KnightyMarkMissing();
            return -1;
        }
    }
    return n;
}

static char *replaced_realpath(const char *path, char *resolved) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return NULL;
    }

    char *out = orig_realpath(path, resolved);
    if (out && KnightyHideFS() && KnightyShouldHidePath(out)) {
        KnightyMarkMissing();
        return NULL;
    }
    return out;
}

static int (*orig_getattrlist)(const char *, void *, void *, size_t, unsigned int) = NULL;
static int (*orig_getattrlistat)(int, const char *, void *, void *, size_t, unsigned int) = NULL;
static int (*orig_statfs)(const char *, struct statfs *) = NULL;
static int (*orig_stat64)(const char *, struct stat *) = NULL;
static int (*orig_lstat64)(const char *, struct stat *) = NULL;

static int replaced_getattrlist(const char *path, void *attrList, void *attrBuf, size_t attrBufSize, unsigned int options) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return -1;
    }
    return orig_getattrlist(path, attrList, attrBuf, attrBufSize, options);
}

static int replaced_getattrlistat(int dirfd, const char *path, void *attrList, void *attrBuf, size_t attrBufSize, unsigned int options) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return -1;
    }
    return orig_getattrlistat(dirfd, path, attrList, attrBuf, attrBufSize, options);
}

static int replaced_statfs(const char *path, struct statfs *buf) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return -1;
    }
    return orig_statfs(path, buf);
}

static int replaced_stat64(const char *path, struct stat *sb) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return -1;
    }
    return orig_stat64(path, sb);
}

static int replaced_lstat64(const char *path, struct stat *sb) {
    if (KnightyHideFS() && KnightyShouldHidePath(path)) {
        KnightyMarkMissing();
        return -1;
    }
    return orig_lstat64(path, sb);
}

void KnightyInstallFSHooks(void) {
    void *stat_sym = (void *)stat;
    void *lstat_sym = (void *)lstat;
    void *stat64_sym = dlsym(RTLD_DEFAULT, "stat64");
    void *lstat64_sym = dlsym(RTLD_DEFAULT, "lstat64");
    void *getattrlistat_sym = dlsym(RTLD_DEFAULT, "getattrlistat");

    MSHookFunction(stat_sym, (void *)replaced_stat, (void **)&orig_stat);
    MSHookFunction(lstat_sym, (void *)replaced_lstat, (void **)&orig_lstat);
    MSHookFunction((void *)fstatat, (void *)replaced_fstatat, (void **)&orig_fstatat);
    MSHookFunction((void *)access, (void *)replaced_access, (void **)&orig_access);
    MSHookFunction((void *)faccessat, (void *)replaced_faccessat, (void **)&orig_faccessat);
    MSHookFunction((void *)open, (void *)replaced_open, (void **)&orig_open);
    MSHookFunction((void *)openat, (void *)replaced_openat, (void **)&orig_openat);
    MSHookFunction((void *)fopen, (void *)replaced_fopen, (void **)&orig_fopen);
    MSHookFunction((void *)readlink, (void *)replaced_readlink, (void **)&orig_readlink);
    MSHookFunction((void *)realpath, (void *)replaced_realpath, (void **)&orig_realpath);
    MSHookFunction((void *)getattrlist, (void *)replaced_getattrlist, (void **)&orig_getattrlist);
    MSHookFunction((void *)statfs, (void *)replaced_statfs, (void **)&orig_statfs);

    if (getattrlistat_sym) {
        MSHookFunction(getattrlistat_sym, (void *)replaced_getattrlistat, (void **)&orig_getattrlistat);
    }
    if (stat64_sym && stat64_sym != stat_sym) {
        MSHookFunction(stat64_sym, (void *)replaced_stat64, (void **)&orig_stat64);
    }
    if (lstat64_sym && lstat64_sym != lstat_sym) {
        MSHookFunction(lstat64_sym, (void *)replaced_lstat64, (void **)&orig_lstat64);
    }
}
