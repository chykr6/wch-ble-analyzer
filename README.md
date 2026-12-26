English · [简体中文](README.zh-CN.md)

<p align="center"><img src="assets/logo.png" width="128" height="128" alt="WCH BLE Analyzer"></p>

# WCH BLE Analyzer

Capture legacy BLE advertisements on channels 37, 38 and 39 simultaneously with the official `BleAnalyzer_A64` driver on Windows x64. Inspect packets in the desktop app or automate analysis with the CLI and MCP. Connection analysis requires an existing capture.

**Before live capture** keep the WCH driver, save your work and exit other capture software. Only one GUI, CLI or MCP session may use the device at a time. Even single-channel mode requires exactly three radios. Multiple sets and incomplete sets are not grouped automatically.

## Install on Windows x64

[Download the installer](https://github.com/chykr6/wch-ble-analyzer/releases/latest/download/WCH-BLE-Setup.exe) or get the portable ZIP and SHA-256 checksums from [Releases](https://github.com/chykr6/wch-ble-analyzer/releases/latest). Use Windows 10/11 x64. From v0.1.1 the offline installer and updater are native Rust applications. This independent project is unaffiliated with WCH. It includes no vendor driver, firmware or SDK. The analyzer listens passively. It cannot send BLE packets or act as a central.

Run the offline installer under your own account. Open **WCH BLE Analyzer** from Start. Other projects can use the installed CLI or [agent guide](.agents/skills/wch-ble-analyzer/SKILL.md) from any directory. No Rust setup is required. See [CLI](#cli) and [MCP](#mcp).

For an unattended install run `WCH-BLE-Setup.exe --quiet`. The installation path, CLI and MCP command are unchanged from v0.1.0. In **Settings** (Ctrl+2), see the version, installation type, last check and release notes. Installed clients check GitHub Releases for a newer stable version on launch at most once every 24 hours. After verifying the download and SHA-256, the updater waits up to six hours for the installed GUI, CLI and MCP clients to exit. It never stops a capture. The binaries are unsigned. This trusts GitHub HTTPS and the publisher account.

Turn off automatic updates in Settings, create an empty `updates.disabled` in `%LOCALAPPDATA%\Programs\WCH BLE Analyzer` or set `WCH_BLE_NO_UPDATE=1` before launch. The environment setting takes precedence. Manual checks bypass the daily timer. With automatic updates off, they fetch only version information. Portable and development builds contact GitHub only on request and never install updates. See the [installation and release guide (Chinese)](docs/RELEASE.md).

Original code uses the [MIT license](LICENSE). The GUI and CLI statically link libusb 1.0.27 (LGPL-2.1-or-later). You may modify them for your own use and reverse engineer them to debug those modifications. See `notices/RELINK.md` and the bundled sources and third-party terms. Application sources are on the same release page.

## Build and run

Use Rust stable MSVC, Visual Studio C++ Build Tools and the Windows SDK. The GUI uses GPUI Kit 1.1.0.

```powershell
./.github/scripts/Initialize-Windows.ps1
cargo build --release --locked
.\target\release\wch-ble-gui.exe
```

## Device overview

Start capture or open a file and press Ctrl+3. Search by name, alias, address, vendor or note. Click a column heading to sort or reverse the order. Favorites stay first. Select a row to see the latest advertising fields and PDU hex. Double-click or use Enter in search to open Capture. The removable device filter combines with the existing expression. Return with Ctrl+3. Overview, Capture and Analytics share one capture and packet store.

- Overview tracks the first 4,096 address and type pairs with valid legacy advertisements or scan responses. Extra packets remain in Capture. The overview reports skipped observations. The device filter also matches decoded requests targeting that address and type. Use `MAC=` for offline data channels.
- Favorite and color changes save immediately. Click Save edits before changing devices to keep an alias (64 characters) and note (512). Only edited entries are stored in plain text in `settings.json`. Clear all four values to remove an entry. Random addresses may rotate or be reused. Separate addresses are never linked automatically.
- RSSI statistics use valid readings. The trend shows the last 64 in arrival order. Each channel uses up to 65 recent advertising observations to compute gaps between matching PDU types, excluding scan responses and duplicate timestamps. Jitter is the median absolute deviation of at least two gaps. Repeats, missing packets and USB timing prevent exact period estimates.
- Vendor names use nine IDs from Nordic’s Bluetooth Numbers Database (BSD-3-Clause). Other IDs appear in hex.

## Inspect packets

1. Choose all three channels or one channel in the toolbar and start capture. Stop before opening a PCAP or Blemn file. Save the session to keep the full analysis before replacing it.
2. Click an address to filter, then click again to clear it. Combine terms with spaces (AND). Try `CH=37 PDU=ADV_IND`, `MAC=AA:BB`, `ATT`, `ERROR` or `CRC`. Use the Errors only button to toggle the `ERROR` term while keeping other terms. Press Enter in the filter to remember it. Address, error and history actions also remember nonempty expressions. The History menu lists the last 16 distinct expressions and lets you clear them.
3. Rows show the original number, time from the first packet, channel, RSSI, PDU, address and summary. Errors carry a `!` marker. Drag the dividers beside the sidebar, below the list or beside the tree. Positions save automatically. Reset layout restores just these three splits.
4. Select a field to highlight HEX and ASCII together. Click a byte to reveal the most specific field. Copy its value or the source bytes. Select PDU to copy the whole PDU. Hex offsets use half-open ranges `[start, end)`. Bit zero is the least significant bit. PCAP pseudo-header, AA and PDU start at `00`, `0A` and `0E`. Blemn and live offsets start at the PDU. Values without a direct source have no highlight.
5. Pause view freezes the list boundary. Capture and statistics continue, with arrivals and capacity in the footer. Resume to keep browsing or follow the tail to resume with auto-scroll. Scrolling up, selecting a packet or changing the filter stops following. Bookmarks `*`, the reference `R` and filter history last for the current session. Δ is selected time minus reference time in microseconds. USB scheduling and independent clocks make cross-channel differences approximate.
6. Export freezes the filtered rows when invoked, excluding arrivals beyond a paused boundary. The dialog shows the match count and cutoff packet number. The footer reports how many were written. Capture may continue. Export creates a new PCAP. Canceling or failing keeps the current session.

The GUI requests a stop after one hour or at the selected packet limit (500,000 by default). Queued packets can still appear while stopping. The sidebar shows up to 256 addresses.

## Analytics

Select a device in Overview and press Ctrl+4. Analytics inherits the expression and the selected device or Capture condition. **Use Capture** reapplies the Capture device and expression. Reset scope includes every channel and device through the current pause boundary. Toggle the expression and channels independently. Undo restores earlier scopes within this session. The device list shows session counts. Search and click up to four address/type pairs or press Enter to toggle the first match. Toggle a symbol to hide a device across all charts or choose Solo.

- Inspect RSSI in dBm (mean and extrema), observed intervals in ms (median and MAD), packet volume per displayed bin, channel shares and CRC failures per checked packet. Interval statistics use the entire window, grouped by device, channel and advertising PDU. They exclude scan responses and duplicate times. USB scheduling and independent clocks limit cross-channel comparisons. Unknown CRC stays unknown. Error records without an address cannot be assigned to a selected device.
- Drag on a time chart, then use **+** to zoom or **View packets** to inspect the selection. Times are relative to the first packet. Ranges include the start and exclude the end. The full range ends one microsecond after the last timestamp. Click a bin to open its samples, including only failed checks for CRC and the later observations for intervals. Return with Ctrl+4. Removing the snapshot restores the previous Capture list.
- Pause freezes the analysis boundary while acquisition and Overview continue. Zoom locks a historical window. Fit all resumes following the full extent. Export uses the Capture list, including any open snapshot.

## Sessions and recovery

- **Ctrl+Shift+S** saves a full `.wchs` session. It includes every packet through the displayed save cutoff, even beyond a paused list or chart selection. It preserves filters, bookmarks, the reference, selections, charts and the return position. Reopen with **Ctrl+O** even after moving the input file. Confirm before replacing the current session or choose Save as for a new file. Capture continues during replacement. Keep originals for file headers, USB frames and sub-microsecond timing. Local device labels and preferences stay on this computer.
- **Ctrl+S** exports only the filtered PCAP snapshot. Neither export nor recovery marks the session saved. An asterisk indicates new live packets, edits to filters, bookmarks or the reference, or a restored copy. Before switching sources or closing, save, discard or cancel. Browsing alone does not trigger a prompt.
- **Ctrl+5** opens History. Reopen or locate one of 16 recent files. A changed fingerprint requires opening the file explicitly. Removing or clearing entries only changes `recent.json`, which contains full paths beside `settings.json`.
- Automatic recovery is **off by default**. In History, choose a directory, 5 / 30 / 120 seconds and 64 / 256 / 1024 MiB. The first copy starts as soon as data is available. Later writes append new packets and update the view. Keep this folder private. Sessions and copies contain unencrypted packets, device addresses, source names and filters. If storage runs out, check space and retry. Files are never pruned automatically.
- After interruption, review the time, packet count, source and integrity in History. Preview or restore, then save to a new file. Capture stays stopped. Large opens, saves and restores can be canceled before publication. GUI limits include 1,000,000 packets, 512 MiB of input or session packet data and 4096 UTF-8 bytes per query.

## Settings and navigation

New users start in Overview. Existing startup preferences are retained. Use Settings at the bottom left to choose the startup page, language, theme and export folder. Language and theme follow the system by default. Choose English or Simplified Chinese and light or dark for immediate changes. Unsupported languages and missing translations fall back to English. Native dialogs use the OS language.

The default channel, packet limit (10,000 / 50,000 / 100,000 / 500,000) and auto-scroll apply to the next capture. Switching pages or restoring defaults keeps the session, filter and selection. Importing PCAP or Blemn opens Capture. Sessions restore their saved page.

Windows stores preferences in `%APPDATA%\wch-ble-analyzer\settings.json`. If the file is corrupt, the app preserves it and uses temporary defaults. Close the app and move the damaged file aside to resume saving.

| Shortcut | Action |
| --- | --- |
| Ctrl+1 / Ctrl+2 | Capture / Settings |
| Ctrl+U / Ctrl+Shift+U / Ctrl+R | In Settings, check now / toggle automatic updates (installed only) / open release notes |
| Ctrl+3 / Ctrl+4 | Overview / Analytics |
| Ctrl+5 | History and recovery |
| Ctrl+Shift+S | Save full session |
| Ctrl+F / Enter in Analytics search | Focus search / toggle first result |
| Alt+↑ / Alt+↓ in Analytics | Pan earlier / later |
| F6 / F7 / F8 in Analytics | Fit all / zoom out / zoom to selection or zoom in |
| F9 in Analytics | Inspect selected interval or visible window |
| Ctrl+Shift+Backspace in a chart snapshot | Restore the original Capture list |
| Enter in device search / Ctrl+Enter in Overview | Inspect the selected device or first match |
| Ctrl+Shift+Backspace in Capture | Remove the device filter |
| Ctrl+B | Toggle navigation width |
| Ctrl+O | Open file |
| Ctrl+S | Export filtered rows |
| Ctrl+F | Focus device search or packet filter |
| Alt+↑ / Alt+↓ | Previous / next device or packet |
| Enter in packet filter | Remember the expression |
| Ctrl+Shift+P / F6 / Ctrl+Shift+A | Pause or resume the view / follow tail / toggle auto-scroll |
| Ctrl+M / F2 / Ctrl+T | Toggle bookmark / next visible bookmark / toggle selected packet as reference |
| F7 / F8 / F9 | Previous field / next field / expand or collapse |
| Shift+F7 / Shift+F8 | Previous byte / next byte |
| Ctrl+Shift+C / Ctrl+Alt+C | Copy value / copy source HEX |

On macOS use Command for open, export and filter. Hardware support there is unverified.

## CLI

```powershell
$cli = "$env:LOCALAPPDATA\Programs\WCH BLE Analyzer\app\wch-ble.exe"
& $cli --help
& $cli devices --identify --json
& $cli scan --seconds 5 --json
& $cli capture --seconds 10 -o sample.pcap --json
& $cli capture --channel 37 --seconds 2 -o ch37.pcap --jsonl
& $cli analyze sample.pcap --json
& $cli mcp
```

- Use new output paths. `capture --mac` filters a full address on the host. Ctrl+C requests a stop. Capture writes the PCAP after stopping.
- `--json` prints one JSON value. `--jsonl` prints array items on separate lines. Capture streams packets followed by a summary. Exit codes are 0 for success, 1 for operational failure or unsupported mode and 2 for argument errors.

## MCP

Use a string or integer request ID. Notifications omit the ID. An invalid ID cannot invoke a tool. A failed import or radio startup keeps the previous session available.

If a running capture fails, call `capture_stop` with its session ID. It reports the failure on every stop. After the first stop error you can query, analyze or export the packets already received. Treat these data as incomplete.

Set `command` to the absolute path of `wch-ble.exe` and `args` to `["mcp"]`. Keep the process running for one session at a time. Use one JSON-RPC message per line over stdio.

Use `capture_start` with `seconds` (1–3600) and optional `mac` for live data (up to 500,000 packets), or pass `path` to import a file. `capture_stop` retains data. Export before the next start replaces the session. Call `analyze_session` before `query_packets` (up to 50 rows per page).

## Formats and limits

- All three clients set connection address conditions to keep unrelated CONNECT_IND packets from taking a receiver off its advertising channel. Capture becomes ready once every selected channel confirms its configuration, even without traffic. The GUI device count reports enumeration only.
- The GUI flags a selected channel after at least 10 seconds without new frames, including while filtering, pausing the display or switching views. Check a known advertiser. Before starting another capture, stop, wait for the queue to drain and save your session. Capture never restarts automatically.
- On an authorized bench, set `WCH_BLE_DIAGNOSTICS` in the current process to the absolute path of an existing writable directory for separate per-second counters. Recording is off by default.
- PCAP input requires version 2.4, a nonzero snapshot length and valid timestamp fractions. Records exceeding that length are rejected, including oversized records exported with a shorter header limit by older builds. Keep the original. Summary RSSI excludes invalid readings and radio or missing records. CRC filtering includes failed checks on truncated frames.
- Read classic DLT 256 PCAP (10-byte pseudo-header, AA and trailing 3-byte CRC, including snaplen cuts with a complete AA) and the Blemn variant used by the two official samples. Export classic PCAP or save a GUI session in `.wchs`. No pcapng or Blemn output. Protect raw captures and device identifiers.
- Live output is limited to type `0x10` frames on 1M channels 37–39. Each radio anchors its first packet to host time and handles microsecond counter wraparound independently. USB scheduling affects cross-channel timing. Use RSSI and intervals as estimates.
- Count `radio`, `missing` and checked `crc` errors separately. These counts cannot establish loss rates. PCAP export skips radio errors and missing placeholders and computes absent advertising CRCs.
- Offline decoding covers common connection, LL Control, ATT/GATT and SMP fields. No cross-packet L2CAP reassembly, full GATT database or payload decryption. `first_data_delay_us` measures from CONNECT_IND to the first observed valid data packet with the same AA. Summaries keep the latest negotiation values and the first 48 key events across connections.
- WinUSB, Linux and macOS backends, hardware address filtering, hopping, 2M/Coded, custom 2.4 GHz and reset remain unverified. `follow` and `24g` return errors. No firmware updater is provided.
