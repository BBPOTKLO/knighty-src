#pragma once

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

bool VeilShouldHidePath(const char *path);
bool VeilShouldHideDylibPath(const char *path);
bool VeilShouldHideURLScheme(const char *scheme);
bool VeilShouldHideBundleId(const char *bundleId);

#ifdef __cplusplus
}
#endif
