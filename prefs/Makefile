TARGET := iphone:clang:latest:15.0
ARCHS = arm64 arm64e

include $(THEOS)/makefiles/common.mk

# Resource-only bundle. A custom prefs executable linked on Linux has a broken
# arm64e ABI and crashes Settings on A12/A13 as soon as Knighty is opened.
BUNDLE_NAME = KnightyPrefs
KnightyPrefs_FILES = stub.c
KnightyPrefs_INSTALL_PATH = /Library/PreferenceBundles

include $(THEOS_MAKE_PATH)/bundle.mk

internal-stage::
	$(ECHO_NOTHING)mkdir -p $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences$(ECHO_END)
	$(ECHO_NOTHING)cp entry.plist $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences/Knighty.plist$(ECHO_END)
	$(ECHO_NOTHING)cp Resources/icon.png $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences/icon.png$(ECHO_END)
	$(ECHO_NOTHING)cp Resources/icon@2x.png $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences/icon@2x.png$(ECHO_END)
	$(ECHO_NOTHING)cp Resources/icon@3x.png $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences/icon@3x.png$(ECHO_END)
	$(ECHO_NOTHING)rm -f $(THEOS_STAGING_DIR)/Library/PreferenceBundles/KnightyPrefs.bundle/KnightyPrefs$(ECHO_END)
