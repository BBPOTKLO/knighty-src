TARGET := iphone:clang:latest:15.0
ARCHS = arm64 arm64e

include $(THEOS)/makefiles/common.mk

BUNDLE_NAME = KnightyPrefs

KnightyPrefs_FILES = KnightyRootListController.m
KnightyPrefs_FRAMEWORKS = UIKit
KnightyPrefs_PRIVATE_FRAMEWORKS = Preferences
KnightyPrefs_INSTALL_PATH = /Library/PreferenceBundles
KnightyPrefs_CFLAGS = -fobjc-arc
KnightyPrefs_LDFLAGS = -F$(THEOS_SDK_PATH)/System/Library/PrivateFrameworks

include $(THEOS_MAKE_PATH)/bundle.mk

internal-stage::
	$(ECHO_NOTHING)mkdir -p $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences$(ECHO_END)
	$(ECHO_NOTHING)cp entry.plist $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences/Knighty.plist$(ECHO_END)
