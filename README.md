# FleetLab
<img width="1201" height="604" alt="FleetLab-–-app-scan-console-12-13-2026_08_51_AM" src="https://github.com/user-attachments/assets/e465eb6c-eef5-46ef-a264-6792f42bb241" />

Desktop app (Windows .exe, built with Electron) that scans an Android app (`.apk` or `.aab`) across a fleet of emulated devices and gives you one report: crashes and ANRs grouped by stack, install/launch failures, cold-start time, and security findings.

## Get the .exe with GitHub Actions

1. Create a new GitHub repository and push this folder to it (`main` branch).
2. Open the **Actions** tab. The workflow **Build Windows exe** runs on every push (or press *Run workflow*).
3. When it finishes, open the run and download the artifact **FleetLab-windows**. It contains:
   - `FleetLab-Setup-1.0.0.exe` (installer)
   - `FleetLab-Portable-1.0.0.exe` (single file, no install)
4. To publish a release automatically, push a tag: `git tag v1.0.0 && git push --tags`.

The workflow runs the unit tests, downloads Google's `bundletool` (so `.aab` files work out of the box), and runs `electron-builder`. The exe is not code-signed, so Windows SmartScreen shows "More info > Run anyway" the first time.

Local build: `npm ci && npm test && npm run fetch-bundletool && npm run dist` (on Windows).
Run without building: `npm ci && npm start`.

## What each feature really does

| Feature | Implementation |
|---|---|
| Read the app | Pure JavaScript parsers for binary `AndroidManifest.xml` (APK) and protobuf manifests (AAB), signing block v2/v3 and v1 certificates, `res/xml` network security config. No Android SDK needed for this part. |
| `.aab` support | `bundletool build-apks --mode=universal`, debug-signed, installed on emulators. Needs Java (bundled with Android Studio). |
| Static findings | Debuggable, backup, cleartext HTTP (manifest + network security config), exported components/providers without permission, risky permissions, old target SDK, debug/weak/expired signing, hard-coded secrets (AWS, Stripe, GitHub, Slack, Google API keys, private keys, JWTs), weak crypto and WebView patterns in dex strings, hard-coded `http://` URLs. Pattern based: review each in context. |
| Device fleet | 10 emulator profiles in 5 classes (Android 8 to 14, 2 to 4 GB RAM, phone / tablet / foldable). "Set up devices" installs system images with `sdkmanager` and creates AVDs with `avdmanager`. |
| Emulators at once | Real parallel emulators (`-read-only`, one port each), limited by your memory slider and CPU count. |
| Total runs | Each run = clean state, launch, a timed session, logcat analysis. Run list built with **pairwise (all-pairs) coverage** over device x persona x proxy x each hostile condition, then ordered gentle to hostile and executed in 4 waves. If nearly every run in a wave cannot install/launch, the rollout halts. |
| Tester style / natural input | Reads the screen with `uiautomator`, taps real controls with gaussian jitter, uneven swipes and pauses, typing bursts, long-presses; answers permission dialogs and ANR dialogs. |
| Hostile conditions | 2G throttling plus network flaps, trim-memory + process death/restore, permission revokes/denies, incoming call, font 130% + forced RTL, airplane mode toggling. All through adb / emulator console. |
| Traffic inspection | The emulator is pointed at a local proxy. You get every host contacted and every plain-HTTP request (flagging tokens in URLs). HTTPS is tunnelled and **not decrypted**. |
| Proxies | "Check proxies" really connects through each one to the test address (Settings). Live proxies are chained into the local proxy per run, for region testing. |
| Local storage scan | Pulls `/data/data/<pkg>` (rootable "Google APIs" images) and looks for tokens/passwords in plain text, plus world-readable files. |
| Exported component fuzzing | Crafted intents / URIs / extras to exported activities, services, receivers; `content query` and SQLi probes for providers; crashes grouped by stack. |
| Test build | Sets `Settings.Global fleetlab_test=1` and passes `--ez fleet_test true` so your own `fleetTest` build can skip emulator/root checks (snippet shown in the app). |
| Tool rankings / Benchmarks | You supply known-vulnerable APKs + a `benchmark.json` (see `samples/`). FleetLab's analyzer (and MobSF, if configured) are scored by precision/recall/F1 per weakness category. Nothing is ranked until you run a benchmark. |
| MobSF | Optional. Point Settings at your own MobSF server + API key; its findings are merged into the report. |

## What you need on the PC that runs scans

- Windows 10/11 x64 with virtualization on (Windows Hypervisor Platform enabled; AMD/Intel virtualization enabled in BIOS).
- Android Studio installed, with **SDK Manager > SDK Tools > Android SDK Command-line Tools (latest)** and **Android Emulator**. Java comes with Android Studio (`jbr`). FleetLab finds these automatically; override in Settings.
- Plenty of RAM and disk: each emulator takes 2 to 4 GB RAM and the system images are several GB each.

Static analysis works without any of this. Open **Settings** to see what is detected.

## Honest limits

- Emulators approximate phones (OS version, RAM, screen). They are not a Samsung or Tecno device farm.
- Real throughput is minutes per run per emulator. 100 to 500 runs is practical; the slider stops at 5,000 and a time limit is available.
- Apps with only ARM native code may fail to install on x86 emulators on older images (reported as a finding).
- Apps that block emulators/root need your `fleetTest` build; FleetLab does not try to defeat protections in production builds.
- Only scan apps you own or are allowed to test, and only use proxies you are allowed to use.

## Layout

```
src/main/main.js          Electron main process + IPC
src/main/preload.js       Safe bridge for the UI
src/main/lib/             axml, pbxml, signing, rules, apk (analysis); devices, adb, chaos, driver,
                          dynamic, scanner (emulator scans); proxy, pairwise, logcat, report, bench, mobsf
src/renderer/             UI (HTML/CSS/JS, based on your prototype)
test/                     node --test unit tests (parsers, pairwise, proxy, logcat, reports)
.github/workflows/        Windows build
```
