# OpenPatch Android agent

A native Android app that enrolls this phone or tablet with the same OpenPatch
server as the Windows, Linux and macOS agents. It runs a foreground service,
reports installed software and CIS-style hardening checks, and processes patch
tasks.

## What it does

- **Enrollment**: paste the server URL and a one-use token from **Deploy &
  directory**. The agent registers as `os_type=android`, stores its node id and
  agent secret in private app storage, and starts protection.
- **Inventory**: installed packages (name, version, package id), OS version,
  build id, kernel, architecture and local IPv4. Up to 800 packages.
- **Hardening checks (device posture, not app CVE scanning)** — Android app
  packages are not indexed by any free CVE feed, so an Android endpoint reports
  zero vulnerability findings by design; these checks are its security signal:
  - screen lock configured
  - storage encryption active
  - security patch level younger than 120 days
  - developer options and USB debugging disabled
  - install-unknown-apps restricted
  - no `su` binary or `test-keys` build
  - screen timeout at most five minutes
  - OpenPatch device administrator active
  - package verification enabled
  - not an emulator
- **Heartbeat and remote tasks**: the service polls every 60 seconds, reports
  results, survives reboot, and posts a low-priority ongoing notification.
- **Managed APK installs**: upload an `.apk` to **Local patch cache** on the
  server with `os_type=android`, the package id and the version — the server
  creates a pending patch on every enrolled Android endpoint. Approve and push
  it, the agent downloads the file with its own secret and hands it to
  Android's PackageInstaller, and the device user confirms the install dialog.
  The "install unknown apps" permission for OpenPatch Agent is requested once
  (the agent opens the settings screen and reports exit 22 until it is on).
- **Guided system updates**: Android does not let an ordinary app install OS
  updates silently. For OS patch tasks the agent opens Settings → System update
  and reports why it could not complete the task. Silent OS updates require
  Android Enterprise device-owner provisioning, which is not part of this app.
- **Device protection**: an optional device administrator can enforce a secure
  lock screen and use Android's remote wipe. Network-triggered wipe is
  deliberately not implemented.

## Build

Requirements: JDK 17+, Android SDK 35, build-tools 35. The Gradle wrapper is
included.

```bash
cd android
./gradlew :app:assembleDebug
```

The APK lands in `app/build/outputs/apk/debug/app-debug.apk`. Install it on a
test device with:

```bash
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

For a release build, add your own signing config; the repository does not ship
signing keys.

## Enroll a device

1. On the dashboard, open **Deploy & directory** and create an enrollment token
   with one use.
2. Install and open the agent.
3. Enter the server address (for example `http://192.168.1.10:3000`), paste the
   token and confirm the device name.
4. Tap **Enroll this device**. The endpoint appears under **Endpoints** with OS
   `Android`, its app inventory and its hardening checks. The console labels it
   `hardening`: Android agents run without root by design and never need it.
5. Optional: tap **Enable device protection** to activate the device
   administrator, and allow notifications so the ongoing service notice is
   visible.

HTTPS with a publicly trusted certificate works. For a private CA, either put
the server behind a proxy with a public certificate or use HTTP on a trusted
LAN; the app does not disable certificate verification.

## Security notes

- The node secret is stored in the app's private `SharedPreferences` and sent
  only to the enrolled server.
- Cleartext HTTP is allowed because self-hosted LAN servers commonly use it.
  Use HTTPS outside a trusted network.
- `QUERY_ALL_PACKAGES` is used only to build the software inventory. That
  permission is restricted on Google Play; this agent is intended for
  self-hosted sideload or private MDM distribution.
- No telemetry, analytics or third-party SDKs.

## Limits

- Silent system patching is not possible for a normal Android app. The agent
  reports the OS patch level and opens the updater; managed APK installs need
  the user's approval.
- The device administrator exposes lock and wipe through Android, not through
  the OpenPatch dashboard yet.
- The agent has been compiled with Gradle 8.9 / AGP 8.7.3 / Kotlin 2.0.21
  against Android 35. It has not been exercised on a physical device in this
  build.
