#import <Preferences/PSListController.h>
#import <Preferences/PSSpecifier.h>
#import <spawn.h>
#import <string.h>
#import <unistd.h>

extern char **environ;

@interface KnightyRootListController : PSListController
@end

@implementation KnightyRootListController

- (NSArray *)specifiers {
    if (!_specifiers) {
        _specifiers = [self loadSpecifiersFromPlistName:@"Root" target:self];
    }
    return _specifiers;
}

- (void)respring {
    pid_t pid;
    static const char *bins[] = {
        "/var/jb/usr/bin/sbreload",
        "/usr/bin/sbreload",
        "/var/jb/usr/bin/killall",
        "/usr/bin/killall",
        NULL
    };
    for (int i = 0; bins[i]; i++) {
        if (access(bins[i], X_OK) != 0) continue;
        if (strstr(bins[i], "killall")) {
            const char *argv[] = { bins[i], "-9", "SpringBoard", NULL };
            if (posix_spawn(&pid, bins[i], NULL, NULL, (char *const *)argv, environ) == 0) return;
        } else {
            const char *argv[] = { bins[i], NULL };
            if (posix_spawn(&pid, bins[i], NULL, NULL, (char *const *)argv, environ) == 0) return;
        }
    }
}

@end
