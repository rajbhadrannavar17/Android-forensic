```
#!/usr/bin/env bash
set -u
BUGREPORT=0; USE_MVT=1
for a in "$@"; do case "$a" in --bugreport) BUGREPORT=1;; --no-mvt) USE_MVT=0;; esac; done
 
command -v adb >/dev/null || { echo "adb not found. Install Android platform-tools."; exit 1; }
PY=$(command -v python3 || true)
 
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT="case_${STAMP}"
mkdir -p "$OUT"/{system,accounts,apps,network,logs,analysis}
LOG="$OUT/collection_log.txt"
log(){ echo "[$(date -u +%FT%TZ)] $*" | tee -a "$LOG"; }
sha(){ if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
run(){ f="$1"; shift; log "CMD: adb shell $*"; adb shell "$@" 2>&1 | tr -d '\r' > "$OUT/$f"; }
 
log "Examiner host: $(uname -a)"
log "adb: $(adb version | head -1)"
adb start-server >/dev/null 2>&1
adb get-state >/dev/null 2>&1 || { log "No authorized device. Accept the USB/wireless debugging prompt."; exit 1; }
 
run system/getprop_all.txt 'getprop'
run system/build_integrity.txt 'for p in ro.build.tags ro.debuggable ro.boot.verifiedbootstate ro.boot.flash.locked ro.build.version.security_patch; do echo "$p=$(getprop $p)"; done'
run system/su_check.txt 'which su; ls -l /system/bin/su /system/xbin/su /sbin/su 2>&1'
run system/dev_settings.txt 'for k in adb_enabled development_settings_enabled; do echo "$k=$(settings get global $k)"; done'
run accounts/accessibility.txt 'settings get secure enabled_accessibility_services'
run accounts/notification_listeners.txt 'settings get secure enabled_notification_listeners'
run accounts/device_policy.txt 'dumpsys device_policy'
run accounts/accounts.txt 'dumpsys account'
run apps/third_party_packages.txt 'pm list packages -3 -f -i'
run apps/all_packages.txt 'pm list packages -f -i -U'
run apps/launcher_activities.txt 'cmd package query-activities --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER'
run apps/dumpsys_package_full.txt 'dumpsys package'
run apps/appops.txt 'dumpsys appops'
run apps/usagestats.txt 'dumpsys usagestats'
run apps/batterystats.txt 'dumpsys batterystats'
run network/connectivity.txt 'dumpsys connectivity'
run network/netstats.txt 'dumpsys netstats'
run network/netstat.txt 'netstat -anp 2>/dev/null || netstat -an 2>/dev/null || cat /proc/net/tcp /proc/net/tcp6'
run network/settings.txt 'for k in http_proxy global_http_proxy_host private_dns_mode private_dns_specifier; do echo "$k=$(settings get global $k)"; done'
run network/wifi.txt 'dumpsys wifi'
run network/ip.txt 'ip addr; ip route'
run system/processes.txt 'ps -A -o USER,PID,PPID,NAME,ARGS'
run system/jobs.txt 'dumpsys jobscheduler'
run system/alarms.txt 'dumpsys alarm'
run system/services.txt 'dumpsys activity services'
log "CMD: adb logcat -d -b all"; adb logcat -d -b all 2>&1 | tr -d '\r' > "$OUT/logs/logcat.txt"
if [ "$BUGREPORT" = 1 ]; then log "Capturing bugreport (slow, very sensitive)"; adb bugreport "$OUT/logs/bugreport.zip" 2>&1 | tee -a "$LOG"; fi
 
if [ "$USE_MVT" = 1 ] && command -v mvt-android >/dev/null; then
  log "Running MVT (updating IOCs if online)"
  mvt-android download-iocs >>"$LOG" 2>&1 || log "IOC update failed (offline?), using cached IOCs"
  mvt-android check-adb --output "$OUT/mvt" >>"$LOG" 2>&1 && echo "ran" > "$OUT/analysis/mvt_status.txt" || echo "failed" > "$OUT/analysis/mvt_status.txt"
else
  echo "not run (mvt-android not installed or --no-mvt)" > "$OUT/analysis/mvt_status.txt"
  log "MVT not run. Install with: pip install mvt"
fi
 
cat > "$OUT/analysis/analyze.py" << 'PYEOF'
#!/usr/bin/env python3
import os, re, sys, json, glob, ipaddress, datetime
mode, out = sys.argv[1], sys.argv[2]
P = lambda *a: os.path.join(out, *a)
def rd(p):
    try: return open(P(p), errors='replace').read()
    except Exception: return ''
F = []
def add(sev, cat, title, detail=''): F.append({'sev': sev, 'cat': cat, 'title': title, 'detail': detail})
def kv(t):
    d = {}
    for l in t.splitlines():
        if '=' in l:
            k, v = l.split('=', 1); d[k.strip()] = v.strip()
    return d
def comps(v):
    v = v.strip()
    return [] if (not v or v == 'null') else [c for c in v.split(':') if c]
 
SYS_OK = ('com.android.', 'com.google.android.marvin.talkback', 'com.google.android.accessibility',
          'com.samsung.android.accessibility', 'com.samsung.accessibility',
          'com.google.android.apps.accessibility', 'com.google.android.gms', 'com.google.android.apps.work')
STORES = {'com.android.vending', 'com.sec.android.app.samsungapps', 'com.amazon.venezia', 'com.xiaomi.mipicks',
          'com.heytap.market', 'com.huawei.appmarket', 'com.oppo.market', 'com.vivo.appstore', 'com.facebook.system'}
SENS = {'RECORD_AUDIO', 'CAMERA', 'READ_SMS', 'RECEIVE_SMS', 'SEND_SMS', 'READ_CALL_LOG', 'PROCESS_OUTGOING_CALLS',
        'ACCESS_FINE_LOCATION', 'ACCESS_BACKGROUND_LOCATION', 'READ_CONTACTS', 'READ_PHONE_STATE',
        'SYSTEM_ALERT_WINDOW', 'REQUEST_INSTALL_PACKAGES'}
KEYWORDS = ('spy', 'stealth', 'keylog', 'snoop', 'mspy', 'flexispy', 'hoverwatch', 'spyzie', 'cocospy', 'xnspy', 'truthspy')
 
def analyze():
    b = kv(rd('system/build_integrity.txt'))
    tags = b.get('ro.build.tags', '')
    if tags and tags != 'release-keys':
        add('SUSPICIOUS', 'System', f'Build keys are "{tags}" (expected release-keys)', 'Custom/modified ROM or non-production build.')
    if b.get('ro.debuggable') == '1':
        add('SUSPICIOUS', 'System', 'ro.debuggable=1', 'Debuggable system image.')
    vbs = b.get('ro.boot.verifiedbootstate', '')
    if vbs and vbs != 'green':
        add('REVIEW', 'System', f'Verified boot state: {vbs}', 'Usually an unlocked bootloader/custom keys. Risk factor, not proof.')
    if b.get('ro.boot.flash.locked') == '0':
        add('REVIEW', 'System', 'Bootloader reports unlocked', 'Verify you unlocked it yourself.')
    try:
        d = datetime.datetime.strptime(b.get('ro.build.version.security_patch', ''), '%Y-%m-%d')
        age = (datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) - d).days
        if age > 365:
            add('REVIEW', 'System', f'Security patch level {d.date()} (~{age // 30} months old)', 'Outdated patches widen exposure to known exploits.')
    except Exception: pass
    su = [l for l in rd('system/su_check.txt').splitlines() if '/su' in l and not re.search(r'No such file|Permission denied|not found', l, re.I)]
    if su:
        add('SUSPICIOUS', 'System', 'su binary present (device appears rooted)', '; '.join(su)[:300])
 
    acc = [c.split('/')[0] for c in comps(rd('accounts/accessibility.txt'))]
    nl = [c.split('/')[0] for c in comps(rd('accounts/notification_listeners.txt'))]
    adm = sorted(set(re.findall(r'admin=ComponentInfo\{([^/}]+)/', rd('accounts/device_policy.txt'))))
    flagged_roles = {}
    allpk = {}
    for l in rd('apps/all_packages.txt').splitlines():
        m = re.match(r'package:(\S+)=(\S+)\s+installer=(\S+)', l)
        if m: allpk[m.group(2)] = (m.group(1), m.group(3))
    for role, lst, what in (('accessibility', acc, 'can read screen content and keystrokes'),
                            ('notification listener', nl, 'can read all notifications incl. OTPs/messages'),
                            ('device admin', adm, 'can resist uninstall / enforce policy')):
        for p in sorted(set(lst)):
            if p.startswith(SYS_OK): continue
            path, inst = allpk.get(p, ('', 'unknown'))
            if path.startswith(('/system/', '/system_ext/', '/product/', '/vendor/', '/apex/')):
                add('INFO', 'Privileges', f'System-partition app with {role} privilege: {p}', 'Part of the OS image; normal.')
                continue
            if inst in STORES:
                add('REVIEW', 'Privileges', f'Store-installed app with {role} privilege: {p} (installer={inst})', f'This {role} app {what}. Likely legitimate; confirm you recognise it.')
                continue
            flagged_roles.setdefault(p, []).append(role)
            add('SUSPICIOUS', 'Privileges', f'Non-system app with {role} privilege: {p}', f'This {role} app {what}. Confirm you recognise and installed it.')
 
    tp = {}
    for l in rd('apps/third_party_packages.txt').splitlines():
        m = re.match(r'package:(\S+)=(\S+)\s+installer=(\S+)', l)
        if m: tp[m.group(2)] = {'installer': m.group(3)}
        else:
            m = re.match(r'package:(\S+)=(\S+)\s*$', l)
            if m: tp[m.group(2)] = {'installer': 'unknown'}
    launchable = set(re.findall(r'^([\w.]+)/', rd('apps/launcher_activities.txt'), re.M))
    have_launcher = bool(launchable)
    info = {}
    for blk in re.split(r'^  Package \[', rd('apps/dumpsys_package_full.txt'), flags=re.M)[1:]:
        name = blk.split(']', 1)[0]
        e = info.setdefault(name, {'perms': set(), 'first': ''})
        e['perms'] |= set(re.findall(r'android\.permission\.([A-Z_]+): granted=true', blk))
        m = re.search(r'firstInstallTime=(.+)', blk)
        if m and not e['first']: e['first'] = m.group(1).strip()
    flagged = []
    for pkg, i in sorted(tp.items()):
        inst = i['installer']
        sens = sorted(info.get(pkg, {}).get('perms', set()) & SENS)
        sideload = inst not in STORES
        nolauncher = have_launcher and pkg not in launchable
        kw = [k for k in KEYWORDS if k in pkg.lower()]
        reasons = []
        if sideload: reasons.append(f'installer={inst} (not a known app store)')
        if nolauncher: reasons.append('no launcher icon')
        if sens: reasons.append('sensitive permissions: ' + ', '.join(sens))
        if kw: reasons.append('name matches monitoring keyword: ' + ','.join(kw))
        if pkg in flagged_roles: reasons.append('holds ' + '/'.join(flagged_roles[pkg]) + ' privilege')
        first = info.get(pkg, {}).get('first', '')
        if first: reasons.append(f'first installed {first}')
        score = (sideload and len(sens) >= 3) or (nolauncher and len(sens) >= 2) or bool(kw) or pkg in flagged_roles \
                or (sideload and nolauncher)
        if score:
            flagged.append(pkg)
            add('SUSPICIOUS', 'Apps', f'Suspect app: {pkg}', '; '.join(reasons))
        elif len(sens) >= 5 or (sideload and sens):
            add('REVIEW', 'Apps', f'App worth verifying: {pkg}', '; '.join(reasons))
    if not have_launcher:
        add('INFO', 'Apps', 'Launcher-icon check unavailable on this Android version', 'Hidden-icon apps could not be auto-detected; check Settings > Apps manually.')
    open(P('analysis/flagged_packages.txt'), 'w').write('\n'.join(flagged) + ('\n' if flagged else ''))
 
    nset = kv(rd('network/settings.txt'))
    px = nset.get('http_proxy', 'null')
    if px not in ('null', '', ':0') or nset.get('global_http_proxy_host', 'null') not in ('null', ''):
        add('SUSPICIOUS', 'Network', f'Global HTTP proxy configured: {px}', 'Traffic may be routed through an interception proxy.')
    if nset.get('private_dns_mode') == 'hostname':
        add('REVIEW', 'Network', f'Private DNS set to {nset.get("private_dns_specifier")}', 'Legitimate if you chose it (e.g. AdGuard/NextDNS); otherwise investigate.')
    vpn = [l.strip()[:200] for l in rd('network/connectivity.txt').splitlines() if re.search(r'ni\{VPN[^}]*CONNECTED', l)]
    if vpn: add('REVIEW', 'Network', 'Active VPN network detected', vpn[0])
    seen = set()
    for l in rd('network/netstat.txt').splitlines():
        m = re.match(r'(tcp6?|udp6?)\s+\d+\s+\d+\s+\S+\s+(\S+):(\d+)\s+ESTABLISHED\s*(\S*)', l)
        if not m: m2 = re.match(r'(tcp6?)\s+\d+\s+\d+\s+\S+\s+(\S+):(\d+)\s+ESTABLISHED\s*(\S*)', l)
        else: m2 = m
        if not m2: continue
        ip = m2.group(2).replace('::ffff:', '')
        try:
            a = ipaddress.ip_address(ip)
            if a.is_private or a.is_loopback or a.is_link_local: continue
        except ValueError: continue
        seen.add((ip, m2.group(3), m2.group(4)))
    if seen:
        add('INFO', 'Network', f'{len(seen)} established external connection(s) in snapshot',
            '; '.join(f'{ip}:{port} {prog}' for ip, port, prog in sorted(seen))[:1500])
 
    ds = kv(rd('system/dev_settings.txt'))
    add('INFO', 'System', 'Debugging state at collection', f"adb_enabled={ds.get('adb_enabled')} (expected 1: enabled by examiner for collection)")
 
    for f in glob.glob(P('mvt', '*_detected.json')):
        try: n = len(json.load(open(f)))
        except Exception: n = 0
        if n: add('IOC-MATCH', 'MVT', f'{n} MVT detection(s) in {os.path.basename(f)}', 'Matched known malicious indicators. Open the file and validate.')
    json.dump(F, open(P('analysis/findings.json'), 'w'), indent=2)
    return flagged
 
def report():
    F = json.load(open(P('analysis/findings.json')))
    by = lambda s: [f for f in F if f['sev'] == s]
    ioc, sus, rev, inf = by('IOC-MATCH'), by('SUSPICIOUS'), by('REVIEW'), by('INFO')
    gp = {}
    for l in rd('system/getprop_all.txt').splitlines():
        m = re.match(r'\[(.+?)\]: \[(.*)\]', l)
        if m: gp[m.group(1)] = m.group(2)
    hashes = [l.split(None, 1) for l in rd('apks/apk_hashes.txt').splitlines() if l.strip()]
    mvt_status = rd('analysis/mvt_status.txt').strip()
    if ioc: risk, verdict = 'HIGH', 'MVT matched known indicators. Treat the device as compromised pending analyst validation.'
    elif sus: risk, verdict = 'MEDIUM', f'{len(sus)} suspicious indicator(s) need manual validation. Compromise is neither confirmed nor ruled out.'
    else: risk, verdict = 'LOW', 'No automated indicator exceeded the suspicion threshold. This does NOT prove the device is clean: spyware can evade these checks, and accounts/certificates need manual review.'
    L = []
    w = L.append
    w('# Mobile Forensic Triage Report\n')
    w(f'Generated (UTC): {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%d %H:%M}  |  Case folder: `{os.path.basename(out.rstrip("/"))}`\n')
    w('## 1. Executive Summary\n')
    w(f'**Automated risk rating: {risk}.** {verdict}\n')
    w(f'Findings: {len(ioc)} IOC match, {len(sus)} suspicious, {len(rev)} review-worthy, {len(inf)} informational. Automated heuristics produce *indicators*, not proof; every item below must be validated by the examiner.\n')
    w('## 2. Device Information\n')
    w(f"- Model: {gp.get('ro.product.manufacturer','?')} {gp.get('ro.product.model','?')}")
    w(f"- Android: {gp.get('ro.build.version.release','?')} (SDK {gp.get('ro.build.version.sdk','?')})")
    w(f"- Security patch: {gp.get('ro.build.version.security_patch','?')}")
    w(f"- Build fingerprint: {gp.get('ro.build.fingerprint','?')}")
    w('- Serial number intentionally omitted from the report (see collection log).\n')
    w('## 3. Methodology\n')
    w('Read-only collection over ADB (getprop, settings, dumpsys, pm, netstat, ps, logcat); rule-based analysis of privilege abuse points, installed apps, permissions, installer sources, launcher visibility, network settings and connections; '
      f'MVT known-IOC scan: **{mvt_status}**; flagged APKs pulled and SHA-256 hashed; all evidence hashed (SHA256SUMS.txt) for chain of custody.\n')
    w('## 4. Evidence Collected\n')
    for root, _, fs in os.walk(out):
        for fn in sorted(fs):
            p = os.path.join(root, fn); rel = os.path.relpath(p, out)
            if rel.startswith('analysis'): continue
            w(f'- `{rel}` ({os.path.getsize(p)} bytes)')
    w('')
    def table(items):
        for f in items: w(f"- **[{f['cat']}] {f['title']}**  \n  {f['detail']}")
        w('')
    w('## 5. Identified Suspicious Activities\n')
    if ioc or sus: table(ioc + sus)
    else: w('None identified by automated checks.\n')
    w('## 6. Indicators of Compromise (IOCs)\n')
    fl = [l for l in rd('analysis/flagged_packages.txt').splitlines() if l]
    if fl:
        w('Suspect package names: ' + ', '.join(f'`{p}`' for p in fl))
    if hashes:
        w('\nAPK SHA-256 (look up on VirusTotal by hash; upload to MobSF for static analysis):')
        for h, n in hashes: w(f'- `{h}`  {n.strip()}')
    ext = [f for f in inf if 'external connection' in f['title']]
    if ext: w('\nExternal connection snapshot (unverified, many are normal Google/CDN traffic):\n' + ext[0]['detail'])
    if not fl and not hashes and not ext: w('No IOCs extracted.')
    w('')
    w('## 7. Risk and Severity Classification\n')
    w(f'- Overall: **{risk}**\n- IOC-MATCH = High; SUSPICIOUS = Medium (needs validation); REVIEW = Low/likely benign; INFO = context.\n')
    w('## 8. Confirmed vs Unverified\n')
    w('**Confirmed (tool-matched):** ' + (', '.join(f['title'] for f in ioc) if ioc else 'none. This script cannot confirm compromise on its own.'))
    w('\n**Unverified suspicions:** ' + (str(len(sus)) + ' item(s) listed in section 5.' if sus else 'none.'))
    w('\n**Possible false positives / verify-only:**\n')
    table(rev if rev else [])
    w('## 9. Possible Attack Vector\n')
    if fl: w('Flagged apps with non-store installers suggest sideloading (physical access to the unlocked phone, a malicious link/APK, or social engineering). Compare each flagged app\'s first-install time with who had access to the device then. Not established by this data alone.\n')
    else: w('Cannot be determined from the collected data.\n')
    w('## 10. Recommended Remediation (evidence first)\n')
    w('1. Archive and hash this case folder; keep a read-only master copy.\n2. Validate flagged items: identify each app, upload hashes/APKs to VirusTotal/MobSF, run MVT with updated IOCs.\n3. Complete the manual checks below from a **different, trusted device**.\n4. Only after evidence is preserved: revoke suspicious privileges, uninstall confirmed-malicious apps, change passwords/2FA from a clean device, sign out unknown sessions.\n5. If compromise is confirmed, back up only essential data (photos/contacts, not apps), then factory reset, and re-set up without restoring app backups. If a person is involved, consider legal/advocacy support before acting.\n')
    w('## Appendix: Manual checks the script cannot do\n')
    w('- Google/Apple/WhatsApp/Telegram: review active sessions, linked devices, recent security activity, recovery email/phone, third-party app access, email forwarding rules.\n- Settings > Security > Encryption & credentials > User certificates: any you did not install.\n- Settings > Apps > Special access: Accessibility, Device admin, Install unknown apps, Display over other apps.\n- Settings > Network: VPN, Wi-Fi proxy, Private DNS.\n- Check phone bill/carrier for SIM-swap or call-forwarding codes (dial `*#21#` to see forwarding status).\n')
    open(P('REPORT.md'), 'w').write('\n'.join(L))
    print(f'RISK: {risk} | IOC {len(ioc)} | SUSPICIOUS {len(sus)} | REVIEW {len(rev)} | INFO {len(inf)}')
 
if mode == 'analyze': analyze()
else: report()
PYEOF
 
if [ -n "$PY" ]; then
  log "Analyzing evidence"
  "$PY" "$OUT/analysis/analyze.py" analyze "$OUT" 2>&1 | tee -a "$LOG"
  if [ -s "$OUT/analysis/flagged_packages.txt" ]; then
    mkdir -p "$OUT/apks"; : > "$OUT/apks/apk_hashes.txt"
    while read -r pkg; do
      [ -z "$pkg" ] && continue
      path=$(adb shell pm path "$pkg" | tr -d '\r' | head -1 | sed 's/^package://')
      [ -z "$path" ] && continue
      log "Pulling APK for $pkg"
      if adb pull "$path" "$OUT/apks/${pkg}.apk" >>"$LOG" 2>&1; then
        echo "$(sha "$OUT/apks/${pkg}.apk" | awk '{print $1}')  $pkg" >> "$OUT/apks/apk_hashes.txt"
      fi
    done < "$OUT/analysis/flagged_packages.txt"
  fi
  "$PY" "$OUT/analysis/analyze.py" report "$OUT" 2>&1 | tee -a "$LOG"
else
  log "python3 not found: collection done, analysis/report skipped. (Termux: pkg install python)"
fi
 
log "Hashing evidence"
( cd "$OUT" && find . -type f ! -name SHA256SUMS.txt | sort | while read -r f; do sha "$f"; done > SHA256SUMS.txt )
tar -czf "${OUT}.tar.gz" "$OUT" && sha "${OUT}.tar.gz" | tee "${OUT}.tar.gz.sha256"
log "DONE. Read ${OUT}/REPORT.md . Archive: ${OUT}.tar.gz"
 
```