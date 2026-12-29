# Nextcloud Sentinel - User Guide

## What is Kill Switch?

Kill Switch is an anti-ransomware protection system built into Nextcloud Sentinel. It monitors file synchronization activity and automatically pauses sync when suspicious patterns are detected.

### Protection Against:

- **Ransomware attacks** - Detects encrypted files before they sync
- **Accidental mass deletion** - Catches `rm -rf` mistakes
- **Malicious encryption** - Identifies files with suspicious entropy
- **Ransom notes** - Blocks sync when ransom note files appear

---

## How It Works

Kill Switch uses several detection methods, among them:

| Detector | What it detects | Speed |
|----------|-----------------|-------|
| **PatternDetector** | Ransomware file extensions (.locked, .encrypted, etc.) and ransom notes | Fastest |
| **CanaryDetector** | Modifications to trap files, created automatically or placed by you | Fast |
| **EmptiedFileDetector** | Existing files cut down to 0 bytes (5 within the time window) | Fastest |
| **Base64Detector** | Existing files whose whole content became base64 text (1 photo or document, or 5 text files within the time window) | Fast |
| **MassDeleteDetector** | Bulk file deletions exceeding thresholds | Fast |
| **EntropyDetector** | Files with unusually high randomness (encrypted data) | Slower |

When a threat is detected at **High** or **Critical** level, sync is immediately paused and you receive an alert.

---

## Configuration

### Accessing Settings

1. Open Nextcloud Desktop Client
2. Go to **Settings** (gear icon)
3. Click **Kill Switch Protection**

### Presets

Choose a preset based on your needs:

| Preset | Delete Threshold | Time Window | Entropy | Best For |
|--------|------------------|-------------|---------|----------|
| **Light** | 20 files | 90 seconds | 7.9 | Developers with frequent bulk operations |
| **Standard** | 10 files | 60 seconds | 7.5 | Most users (recommended) |
| **Paranoid** | 5 files | 30 seconds | 7.2 | Maximum security |

### Custom Settings

- **Delete Threshold**: Number of deletions before triggering (default: 10)
- **Time Window**: Seconds to count deletions (default: 60)
- **Entropy Threshold**: Randomness level to flag (default: 7.5, max 8.0)

---

## Understanding Alerts

When Kill Switch triggers, you'll see an alert dialog:

### Threat Levels

| Level | Color | Meaning | Action |
|-------|-------|---------|--------|
| **Low** | Blue | Slightly suspicious | Logged only, sync continues |
| **Medium** | Yellow | Moderately suspicious | Warning shown, sync continues |
| **High** | Orange | Likely threat | **Sync paused**, review required |
| **Critical** | Red | Definite threat | **Sync paused**, immediate review |

### What To Do When Alerted

1. **Don't panic** - Sync is paused, your cloud data is safe
2. **Review the files** - Check the list of affected files in the alert
3. **Investigate** - Are these files you recognize? Did you delete them intentionally?
4. **Decide**:
   - If legitimate: Click "Resume Sync"
   - If suspicious: Click "Keep Paused" and investigate further

---

## False Positives

Some legitimate operations may trigger alerts. Kill Switch includes whitelists to reduce false positives:

### Whitelisted Directories (not counted as suspicious)

These directories are commonly bulk-deleted during development:

- `node_modules`, `.npm`, `.yarn`
- `build`, `dist`, `out`, `target`
- `.git`, `.svn`, `.hg`
- `__pycache__`, `.pytest_cache`, `venv`
- `.idea`, `.vscode`, `.vs`
- `.cache`, `.gradle`, `.m2`
- `tmp`, `temp`

### High-Entropy Files (not flagged)

These file types naturally have high entropy:

- Compressed: `.zip`, `.7z`, `.rar`, `.gz`
- Media: `.jpg`, `.png`, `.mp4`, `.mp3`
- Documents: `.pdf`, `.docx`, `.xlsx` (internally compressed)
- Already encrypted: `.gpg`, `.aes`

---

## Using Canary Files

Canary files are "trap" files that should never be modified. If ransomware encrypts them, Kill Switch triggers immediately.

### Automatic Canary Files

The client creates hidden files whose name starts with
`.cardea-sentinelle-ne-pas-modifier`: two at the root of each sync folder and
one in each of its direct subfolders (the first 100, except Git repositories).

- They stay on your computer: they are never sent to the server, to your other
  devices or to people you share a folder with.
- They are checked at the start of each synchronization. A modified or renamed
  one, or one missing from the root, pauses the sync.
- If you changed or deleted one yourself, click **Reset**: it is created again.
- To get rid of them, clear **Create trap files automatically** in
  **Settings > Kill Switch**. They are removed at the next synchronization.

### Adding Your Own

1. Create a small text file named `_canary.txt` or `.canary`
2. Place it in important folders you want to protect
3. Never modify these files yourself

Example canary file content:
```
DO NOT MODIFY THIS FILE
This is a canary file for ransomware detection.
If this file changes, sync will be paused.
```

### How It Works

- CanaryDetector monitors files matching `*canary*` or `_canary*`
- Any modification or deletion triggers **Critical** alert
- Sync pauses immediately

---

## Malware Scanner

The scanner looks at each file before it is uploaded, and after it was
downloaded but before it appears in your folder. It does not replace an
antivirus. It looks for the tricks malware uses to get opened, and compares
files up to 100 MB with public lists of known malware.

| Found | Example |
|-------|---------|
| A program named like a document | `facture.pdf.exe`, also inside a `.zip`; or a `photo.jpg` that is really a program |
| A trapped shortcut | A `.lnk` that starts a hidden command to download something |
| A dangerous macro | A Word or Excel file whose macro starts by itself, downloads and runs a program; a `.docx` that contains macros |
| Known malware | Any file whose content is on one of the lists below |

Ordinary programs such as `setup.exe` are not a problem.

A suspicious file is **not synchronized**. Everything else keeps syncing, and
nothing is deleted: your file stays where it is, or on the server. It is listed
in **Settings > Kill Switch > Malware Scanner**.

- If you trust it, select it and click **This File Is Safe...**. If its content
  changes later, it is checked again.
- To only be told about suspicious files, clear **Do not synchronize suspicious
  files**.
- To test the scanner, use the harmless [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/).
  Your antivirus may remove it first.

### Lists of Known Malware

Once a day, the client downloads lists of hashes (fingerprints of files). The
comparison happens on your computer: neither your files nor their hashes are
sent anywhere. Clear **Also recognize known malware** to turn this off.

| List | What you need |
|------|---------------|
| [signature-base](https://github.com/Neo23x0/signature-base) (Florian Roth and contributors, [DRL 1.1](https://github.com/Neo23x0/signature-base/blob/master/LICENSE)), about 3,000 hashes | Nothing |
| [MalwareBazaar](https://bazaar.abuse.ch), what was reported in the last 48 hours, added up day after day | A free key from [auth.abuse.ch](https://auth.abuse.ch), for not-for-profit use. Commercial use may need a subscription, see its [terms](https://abuse.ch/terms-of-use/) |

To start with everything MalwareBazaar knows, download its complete list of
hashes from the [export page](https://bazaar.abuse.ch/export/) and click
**Import List...**.

---

## Dashboard

Access the Kill Switch Dashboard from Settings to view:

- **Files Analyzed**: Total files checked
- **Threats Blocked**: Number of threats stopped
- **False Positives**: Reports you've marked as false alarms
- **Top Detectors**: Which detectors trigger most often
- **Timeline**: Activity over 24h, 7 days, or 30 days

### Exporting Statistics

Click "Export CSV" to download statistics for analysis or reporting.

---

## Troubleshooting

### Kill Switch triggers too often

1. Switch to **Light** preset
2. Add frequently-deleted directories to whitelist
3. Review your workflow for bulk operations

### Kill Switch doesn't detect threats

1. Ensure Kill Switch is **Enabled** in settings
2. Switch to **Paranoid** preset for maximum detection
3. Check that detectors are registered (see Dashboard)

### Sync won't resume after alert

1. Click the Kill Switch icon in system tray
2. Select "Reset Kill Switch"
3. Review and dismiss any pending alerts
4. Sync will resume automatically

---

## FAQ

**Q: Does Kill Switch slow down sync?**
A: Minimal impact. PatternDetector (fastest) runs first and catches most threats. EntropyDetector (slowest) only runs if needed.

**Q: Can ransomware bypass Kill Switch?**
A: No protection is 100%. Kill Switch detects known patterns. Keep backups and stay vigilant.

**Q: What happens to files when sync pauses?**
A: Local files remain unchanged. Cloud files are not affected. Once you resume, sync continues normally.

**Q: Can I disable Kill Switch temporarily?**
A: Yes, toggle "Enable Kill Switch" in settings. Not recommended for extended periods.

**Q: How do I report a false positive?**
A: In the alert dialog, click "Report False Positive". This helps improve detection.

---

## Getting Help

- **Documentation**: https://github.com/nextcloud/desktop/wiki
- **Issues**: https://github.com/nextcloud/desktop/issues
- **Forum**: https://help.nextcloud.com

---

*Nextcloud Sentinel Edition - Protection You Can Trust*
