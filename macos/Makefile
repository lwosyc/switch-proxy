CXX      := clang++
CXXFLAGS := -O2 -std=c++20 -Wall -Wextra -fobjc-arc
LDFLAGS  := -framework Cocoa

APP_NAME := SwitchProxy
BUILD    := build
APP_DIR  := $(BUILD)/$(APP_NAME).app
BIN      := $(APP_DIR)/Contents/MacOS/$(APP_NAME)
INSTALL  := /Applications/$(APP_NAME).app

.PHONY: all clean install

all: $(APP_DIR)

$(APP_DIR): src/main.mm Info.plist SwitchProxy.icns
	@mkdir -p $(APP_DIR)/Contents/MacOS $(APP_DIR)/Contents/Resources
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $(BIN) src/main.mm
	@cp Info.plist $(APP_DIR)/Contents/Info.plist
	@cp SwitchProxy.icns $(APP_DIR)/Contents/Resources/SwitchProxy.icns
	@codesign --force --deep --sign - $(APP_DIR) >/dev/null 2>&1 || true

install: all
	@pkill -x $(APP_NAME) >/dev/null 2>&1 || true
	@sleep 0.3
	@rm -rf $(INSTALL)
	@cp -R $(APP_DIR) $(INSTALL)
	@codesign --force --deep --sign - $(INSTALL) >/dev/null 2>&1 || true

clean:
	@rm -rf $(BUILD)
