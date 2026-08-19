#import <Preferences/PSListController.h>
#import <Preferences/PSSpecifier.h>
#import <UIKit/UIKit.h>
#import <spawn.h>
#import <string.h>
#import <unistd.h>

extern char **environ;

@interface KnightyRootListController : PSListController
@end

@implementation KnightyRootListController

- (NSArray *)specifiers {
    if (!_specifiers) {
        @try {
            _specifiers = [self loadSpecifiersFromPlistName:@"Root" target:self];
        } @catch (NSException *ex) {
            _specifiers = [NSMutableArray array];
        }
        if (!_specifiers) _specifiers = [NSMutableArray array];
    }
    return _specifiers;
}

- (void)openAppList {
    Class cls = NSClassFromString(@"ATLApplicationListMultiSelectionController");
    if (!cls) {
        UIAlertController *alert = [UIAlertController
            alertControllerWithTitle:@"AltList required"
            message:@"Install AltList from opa334’s repo (https://opa334.github.io), then respring."
            preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
        [self presentViewController:alert animated:YES completion:nil];
        return;
    }

    PSSpecifier *spec = [PSSpecifier
        preferenceSpecifierNamed:@"Enabled Applications"
        target:self
        set:NULL
        get:NULL
        detail:cls
        cell:PSLinkListCell
        edit:Nil];
    [spec setProperty:@"com.rezi.knighty" forKey:@"defaults"];
    [spec setProperty:@"enabledApplications" forKey:@"key"];
    [spec setProperty:@"com.rezi.knighty/ReloadPrefs" forKey:@"PostNotification"];
    [spec setProperty:@NO forKey:@"defaultApplicationSwitchValue"];
    [spec setProperty:@YES forKey:@"useSearchBar"];
    [spec setProperty:@YES forKey:@"showIdentifiersAsSubtitle"];
    [spec setProperty:@YES forKey:@"includeIdentifiersInSearch"];
    [spec setProperty:@[@{@"sectionType": @"User"}, @{@"sectionType": @"System"}] forKey:@"sections"];

    PSListController *controller = [[cls alloc] init];
    [controller setSpecifier:spec];
    [self.navigationController pushViewController:controller animated:YES];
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
