# Android Forensic Triage

`android_forensic_triage.sh` collects a read-only mobile-forensics snapshot from an authorized Android device over ADB, runs local heuristic analysis, optionally runs MVT, extracts flagged APKs, and produces a Markdown report.

## Requirements

- Linux or macOS host
- Android SDK Platform Tools (`adb`)
- Python 3 for analysis and report generation
- An Android device with USB or wireless debugging enabled
- Optional: `mvt-android`

Install MVT only if required:

```bash
python3 -m pip install mvt
```

## Prepare the device

1. On the device, enable **Developer options** and **USB debugging**.
2. Unlock the device and connect it through USB, or configure a trusted wireless ADB connection.
3. Accept the device authorization prompt on the Android screen.
4. Approve collection prompts that appear on the device.

Only collect from a device you own or are authorized to examine.

## Usage

Make the script executable:

```bash
chmod +x android_forensic_triage.sh
```

Run a standard collection:

```bash
./android_forensic_triage.sh
```

Skip the MVT scan:

```bash
./android_forensic_triage.sh --no-mvt
```

Include an Android bug report:

```bash
./android_forensic_triage.sh --bugreport
```

You can combine the options:

```bash
./android_forensic_triage.sh --bugreport --no-mvt
```

For a device with exactly one authorized ADB target, no additional target option is required.

## Output

The script creates a timestamped directory named `case_YYYYMMDDTHHMMSSZ`, plus a compressed archive:

```text
case_YYYYMMDDTHHMMSSZ/
├── system/
├── accounts/
├── apps/
├── network/
├── logs/
├── analysis/
├── apks/
├── REPORT.md
├── collection_log.txt
└── SHA256SUMS.txt

case_YYYYMMDDTHHMMSSZ.tar.gz
case_YYYYMMDDTHHMMSSZ.tar.gz.sha256
```

Open `REPORT.md` for the summary and identified indicators. Review `collection_log.txt` for command execution and collection status.

## Evidence handling

The output may contain sensitive data, including account names, notification data, process information, network state, log messages, and APK files.

- Store evidence on an encrypted drive.
- Preserve the original archive and SHA-256 checksum.
- Do not upload evidence files or APKs to public services without authorization.
- Keep an access-controlled copy as the working evidence copy.
- Record the examiner, collection date, and device details in a separate case log.

The collection is intended for defensive forensic triage. It does not establish guilt or prove compromise.

## Interpretation

The automated report uses indicators and heuristics. Common false positives include legitimately unlocked bootloaders, corporate VPNs, private DNS resolvers, accessibility tools, device administrators, sideloaded applications, and external application traffic.

An IOC-MATCH or SUSPICIOUS result requires manual validation. A LOW or no-indicator result does not prove that the device is clean, because spyware and malware can evade static checks.

Before remedial action:

1. Preserve and hash the evidence.
2. Validate package names and APK hashes independently.
3. Review active sessions and account security from a trusted device.
4. Check accessibility, notification, device-admin, VPN, proxy, and certificate settings.
5. Update MVT indicators and rerun only with authorized handling of the evidence.

## Options

| Option | Description |
|---|---|
| `--bugreport` | Capture a full Android bug report; may be slow and is highly sensitive |
| `--no-mvt` | Skip Mobile Verification Toolkit collection |

## Disclaimer

Automated findings are not legal, malware, or compromise determinations. Obtain informed authorization before collecting, preserve chain of custody, and follow applicable privacy and evidence-handling requirements.
