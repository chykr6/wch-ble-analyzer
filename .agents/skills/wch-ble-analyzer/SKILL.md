---
name: wch-ble-analyzer
description: Use WCH BLE Analyzer, the wch-ble CLI or stdio MCP to diagnose embedded BLE advertising, immediate disconnects, PHY/MTU/DLE negotiation, ATT, CRC errors and missing packets, including offline .blemn and DLT 256 PCAP files.
---

# Diagnose BLE traffic

For a controller project, use the installed Windows CLI from any working directory. No checkout, Rust toolchain or vendor SDK is needed. Resolve the absolute executable path in PowerShell and reuse it for every command below. Replace `wch-ble` in examples with `& $cli`. Keep captures outside the installation and firmware source folders.

```powershell
$cli = "$env:LOCALAPPDATA\Programs\WCH BLE Analyzer\app\wch-ble.exe"
& $cli --help
```

If missing, see the [Windows release](https://github.com/chykr6/wch-ble-analyzer/releases/latest). The analyzer observes live legacy 1M advertising on channels 37–39 only. It cannot act as a BLE central, inject packets, send GATT commands, connect to a peripheral or flash a controller. Use a separate authorized central for stimulus. Report observed packets per channel and any host-side gaps. Do not infer an exact RF transmission or reception count from software counters.

Confirm the target, expected advertising interval and reproduction steps. Use only authorized traffic. On Windows, keep the WCH driver and check that all three radios reply with `3332` using `wch-ble devices --identify --json`. For error 5, ask the operator to save work and exit the official application before retrying. Use one capture client at a time.

Run `wch-ble scan --seconds 5 --json`. Identify the target by name, manufacturer data and address. Random addresses can change. Substitute the authorized address in `wch-ble capture --mac AA:BB:CC:DD:EE:FF --seconds 10 -o run.pcap --json`. Filtering runs on the host. Choose a new output path and inspect the summary with `wch-ble analyze run.pcap --json`.

## MCP sessions

Keep one `wch-ble mcp` stdio child alive across calls. For live capture, call `list_devices`, then `scan_advertisers`. Pass `seconds` to `capture_start`, wait for the returned `session` before reproducing the issue, then pass it to `capture_stop`. Export with `export_pcap` using `session` and a new `output` path before starting another session, which replaces the data.

Live capture covers legacy advertising channels only. For connection diagnostics, pass an existing official .blemn or compatible PCAP as `path` to `capture_start`. Absence of data channels in a live capture cannot establish connection failure.

Call `analyze_session` before `query_packets`. Pass `session` to both. Start with `limit` 5. Narrow by `pdu`, `mac`, decimal `handle`, `from_us`, `to_us` or `errors_only`. Use `next` as the next `offset` and stop once evidence is sufficient. The summary keeps at most 48 key events. Use `types` to plan further queries.

## Interpret evidence

- For missing advertisements, check channel assignments, antenna distance and scan duration over several periods. Missed packets can multiply the observed same-channel interval `median_gap_us`.
- For early disconnects, check CONNECT_IND CI, latency and timeout, first data delay and LL_TERMINATE_IND reason. If termination is absent, report the observation window and leave the cause open.
- Compare LL_PHY_REQ/RSP/UPDATE_IND, LL_LENGTH_REQ/RSP and ATT_EXCHANGE_MTU_REQ/RSP. Report both MTU limits and their minimum. Trace ATT_ERROR_RSP to the request by handle.
- A null CRC rate means no checks were available. Report `radio`, `missing` and `crc` separately. PCAP export skips radio errors and missing placeholders and recomputes missing advertising CRCs. Compare near and far observations. Require same-direction SN, NESN and payload evidence for retransmissions. Repeated advertisements do not count.
