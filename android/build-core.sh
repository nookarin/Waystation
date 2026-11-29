#!/usr/bin/env sh
# Builds the Go networking core (../mobile) into app/libs/waystation.aar (AND-2).
# Needs: Go, the Android SDK with an NDK, and gomobile
#   go install golang.org/x/mobile/cmd/gomobile@latest
set -eu
cd "$(dirname "$0")/.."
: "${ANDROID_HOME:?set ANDROID_HOME to the Android SDK}"
# -checklinkname=0: pion/transport reaches into net via go:linkname
# (github.com/wlynxg/anet), which Go 1.23+ refuses to link by default.
gomobile bind -v \
  -target=android/arm64,android/amd64 \
  -androidapi 29 \
  -javapkg com.nookarin.waystation.core \
  -ldflags="-s -w -checklinkname=0" \
  -o android/app/libs/waystation.aar \
  ./mobile
