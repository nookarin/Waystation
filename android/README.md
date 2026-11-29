# Waystation for Android

Kotlin and Jetpack Compose shell around the same Go networking core as the Rider (`../mobile`).

- **Sign in:** scan the ticket QR code from the Departures Board (Devices, then Add a device), or paste the ticket.
- **VPN:** Android's `VpnService` creates the TUN device. Only the mesh range is routed into it, so the rest of the
  phone's traffic does not use the VPN. The Go core runs WireGuard, NAT traversal and the Signal Box on that device.
- **Departures Board:** shown in a WebView. Android apps do not trust user-installed CAs, so the app pins the
  Station's CA instead: the ticket carries the CA's SHA-256 fingerprint, the app fetches the CA certificate and
  accepts it only if it matches, and then accepts Board certificates only if that CA signed them.
  The WebView stays on the Board's address.

## Build

Needs JDK 17+, the Android SDK (API 36) with an NDK, Gradle 8.14+, Go, and gomobile
(`go install golang.org/x/mobile/cmd/gomobile@latest`).

```
export ANDROID_HOME=...            # the SDK
./build-core.sh                    # Go core -> app/libs/waystation.aar
gradle :app:assembleDebug          # -> app/build/outputs/apk/debug/app-debug.apk
```

The minimum Android version is 10 (API 29).

## Status

Builds only. Not yet run on a phone, so these are unverified: enrolling by QR, reaching the mesh from mobile data,
and browsing Lockers in the app (the Phase 4 acceptance test).

## Known limitations

- **Mesh range must not overlap the phone's networks.** The app routes the whole mesh range into the VPN and does not
  `protect()` the Go core's sockets. The default (`10.77.0.0/16`) is fine; a mesh range of `100.64.0.0/10` can collide
  with mobile carriers that hand out addresses and DNS servers in that range.
- No foreground notification yet, so Android may stop the VPN when the app is in the background.
- Not yet run on a phone (see Status).
