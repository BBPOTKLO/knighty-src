# Knighty — rootless JB hide tweak for Dopamine iOS 18+
# Build: make package THEOS_PACKAGE_SCHEME=rootless
# Install: copy .deb to device, dpkg -i

TARGET := iphone:clang:latest:15.0
ARCHS = arm64 arm64e
INSTALL_TARGET_PROCESSES = SpringBoard Preferences

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = Knighty

Knighty_FILES = src/Tweak.x src/Rules.m src/FSHooks.m src/DyldHooks.m src/NetHooks.m src/Prefs.m
Knighty_CFLAGS = -fobjc-arc -Wno-unused-function
Knighty_FRAMEWORKS = UIKit Foundation

include $(THEOS_MAKE_PATH)/tweak.mk
SUBPROJECTS += prefs
include $(THEOS_MAKE_PATH)/aggregate.mk

ifeq ($(THEOS_PACKAGE_SCHEME),rootless)
internal-package::
	@echo "[Knighty] Built rootless package for Dopamine /var/jb"
endif
