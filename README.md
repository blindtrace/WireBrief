# WireBrief

**From raw PCAP to analyst-ready report, powered by `tshark`. Built with nothing but the Python standard library.**

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Engine](https://img.shields.io/badge/engine-tshark-informational)

`wirebrief.py` reads a capture with `tshark`, correlates flows, DNS, HTTP, TLS and (when present) process information, and writes a single self-contained **HTML** report plus a **Markdown** copy.

It is built for SOC analysts, incident responders and DFIR practitioners who need a repeatable, evidence-backed account of what happened in a capture: documented, verifiable and ready to hand over, rather than a pile of raw tshark output.

WireBrief does not give verdicts. It surfaces what deserves a look, explains in plain sentences who talked to whom, when and how much, links related events together, and gives you a Wireshark filter for every claim so you can confirm it yourself.

---

## How to use

```bash
python3 wirebrief.py capture.pcapng
```

The report is written to a new folder named after the capture and the time of the run, for example `report_capture_20261222_231500/`. Open `report.html` in any browser.

---

## Why this exists

Raw `tshark` output is accurate but slow to read:

- IPs and ports are glued together (`10.0.0.5:51234`), and direction is implicit.
- The same server appears dozens of times because browsers open many parallel connections.
- Ad, CDN, OCSP, SSDP and mDNS chatter buries the traffic that actually matters.
- Nothing connects a download to what the host did next.
- Nothing tells you *what looks suspicious*, or why.

WireBrief fixes that by **grouping, labelling, filtering noise, correlating and flagging**, while keeping every claim traceable to the evidence it saves next to the report.

---

## Features

- **Findings written as sentences.** Each finding says who, what, when, how often and how much, for example:
  `10.0.0.34 made an unencrypted POST request straight to the IP address 209.94.62.96:4321: /stash, sending 851 B of not readable text (looks encrypted or encoded). This is the same server that delivered 'RobRunAimBot.exe' at 02:02:39.`
  Every finding has its source, destination, time, MITRE ATT&CK reference and a click-to-copy Wireshark filter.
- **Event chain per host.** Starting from a file the host downloaded (or its first finding), WireBrief lists what the host did next, with the time since the start and the reason each event is linked: *same server that delivered the file*, *first time this host contacted this destination*, and so on.
- **Process information (Wireshark 5).** If the capture was recorded with `--process-info`, WireBrief reads the process records directly from the pcapng file: PID, name, parent, user, start time, path and command line. It adds a Process column to the findings and the event chain, and flags programs running from user folders, shells with inline commands, and destinations that switch from one process to another. Works with any `tshark` version. If the capture has no process data, the section is simply left out.
- **Real file checks.** Files downloaded over HTTP are extracted, hashed (SHA-256) and identified by their content, not their name: a full PE header check (Windows EXE/DLL) and ELF check. A text file that starts with `MZ` is reported as *not a real program*. A request answered with 404 is reported as *no file received*.
- **Per-connection domain names.** Each connection gets its name from its own TLS SNI, its own HTTP Host, or the DNS answer that same client received just before connecting, so one IP shared by several domains is not mislabelled.
- **Clear conversations.** IP and port are separate columns. The client is the side that sent the first SYN. Traffic is shown per direction and counted as payload bytes.
- **Noise control.** A user-editable `allowlist.txt` (domain suffixes) moves ad/CDN/OCSP traffic into collapsed sections. Multicast, broadcast, SSDP and mDNS (`.local`) traffic is never treated as an outside host.
- **IOC table** with defanged URLs and hashes, ready to copy into a ticket or TI platform.
- **Evidence integrity.** The input file is only read. Its SHA-256 is recorded, and every run writes to a fresh folder so evidence from different runs never mixes.
- **Safe extraction.** Extracted files are saved with a `.bin` suffix, so a program pulled from traffic cannot be started by a double-click.
- **Interactive HTML.** Sortable columns, a global search box, collapsible noise sections. One file, no external assets, works offline.
- **Zero dependencies.** Python standard library only.

---

## Requirements

- Python 3.8+
- [`tshark`](https://www.wireshark.org/docs/man-pages/tshark.html) (Wireshark CLI) available in your `PATH`
  - Linux: `sudo apt install tshark`
  - macOS: `brew install wireshark`
  - Windows: install Wireshark and add its folder to `PATH`

Tested with tshark 3.6 and later. Optional fields such as `tls.handshake.ja3` are used when your `tshark` supports them and skipped automatically otherwise.

---

## Usage

```bash
# Basic usage (new output folder per run)
python3 wirebrief.py capture.pcapng

# Choose the output folder
python3 wirebrief.py capture.pcapng -o report_out

# Also analyze IPv6 traffic
python3 wirebrief.py capture.pcapng --ipv6

# Custom allowlist location
python3 wirebrief.py capture.pcapng --allowlist my_allowlist.txt
```

| Option | Description | Default |
|---|---|---|
| `pcap` | Path to the capture file (`.pcap` / `.pcapng`) | required |
| `-o, --out` | Output folder. If it exists, only WireBrief's own previous outputs are cleared | `report_<capture>_<date_time>` |
| `--ipv6` | Also analyze IPv6 traffic. Without it, the report states how many IPv6 packets were skipped | off |
| `--allowlist` | File with noise-domain suffixes, one per line | `allowlist.txt` (created on first run) |

### Output

```
report_<capture>_<date_time>/
├── report.html              # main interactive report
├── report.md                # Markdown copy (GitHub-friendly)
└── raw/
    ├── connections.csv      # every flow: client, server, ports, bytes each way, domain and its source
    ├── http_requests.csv    # every HTTP request and the answer it got
    ├── dns_queries.csv
    ├── tls_hellos.csv
    ├── findings.csv         # the findings table, ready for a spreadsheet or SIEM
    └── extracted/           # files pulled from HTTP traffic, saved as frame<N>_<name>.bin
```

> ⚠️ `raw/extracted/` can contain real malware. Handle it only in an isolated analysis environment.

---

## Report structure

| # | Section | What it answers |
|---|---|---|
| 1 | Case information & evidence integrity | Which file, what hash, which tool version, IPv6 status |
| 2 | Executive summary | The main findings at a glance |
| 3 | Capture overview | Duration, volume, protocol distribution |
| 4 | Internal hosts & conversations | Who talked to whom internally, and on which ports |
| 5 | Top external destinations | Grouped by IP and domain, with the hosts that contacted them |
| 6 | DNS analysis | Top queries, failed lookups, random-looking names |
| 7 | HTTP analysis | Cleartext requests, methods, answers, user agents |
| 8 | TLS analysis | SNI names and JA3 fingerprints |
| 9 | Unusual internal connections | Internal traffic on uncommon ports |
| 10 | Beaconing detection | Connections at regular intervals |
| 11 | Extracted files | Files with SHA-256 and real file type |
| 12 | Suspicious findings | In time order, each with from, to, process, filter and ATT&CK |
| 13 | Event chain per host | What each host did after a download or first finding, and why each event is linked |
| 14 | Processes seen in the capture | Only when the capture has process data |
| 15 | IOCs | IPs, domains, defanged URLs, hashes |
| 16 | Limitations & recommendations | Scope caveats and next steps |

Sections are numbered automatically; without process data the report has 15 sections.

---

## Detection rules

Every rule is simple and readable in the source, so you can tune or extend it.

| Finding | Logic | MITRE ATT&CK |
|---|---|---|
| Internal connection on an uncommon port | Private-to-private flow whose server port is not a common service port | T1571 |
| Large upload to an outside host | Per client and server: ≥ 1 MB of payload sent and more than 3× what came back | T1048 |
| Program or script download over HTTP | Linked to the server's answer: confirmed program (valid PE/ELF), unchecked file, fake program, or error / no answer | T1105 |
| Web script over cleartext HTTP | `.php`, `.asp`, `.aspx`, `.jsp`, `.cgi` | — |
| HTTP straight to an IP address | `Host` header is an outside IP; the domain seen for that IP elsewhere in the capture is added | T1071.001 |
| Cleartext POST to an outside host | Includes the size sent and whether the content is readable text or looks encrypted/encoded | T1041 |
| Same server, later activity | A server that delivered a confirmed program later receives a POST or a large upload | T1041 / T1048 |
| Unusual User-Agent | Scripting tools or very old browsers (python, curl, wget, PowerShell, Go, Java, old MSIE) | T1071.001 |
| Many failed DNS lookups | Per client: ≥ 10 failures and ≥ 30% of its queries | T1568.002 |
| Random-looking or very long domain | Label ≥ 12 characters with high randomness, or name > 50 characters; `.local` and `.arpa` excluded | T1568 |
| Watchlist service | Paste, file-sharing and tunnel services (e.g. pastebin, ngrok, duckdns) | T1102 |
| Beaconing | ≥ 6 connections to one destination, average interval ≥ 3 s, very low variation | T1071 |
| Program running from a user folder | Process path in Downloads, Desktop, Temp, AppData or Public that made network connections (process data only) | T1204.002 |
| Shell with an inline command | powershell, cmd, wscript, mshta, rundll32 and similar with a command line (process data only) | T1059 |
| Destination taken over by another process | The same destination contacted by different processes over time (process data only) | T1055 |

> These are **leads for triage**. A finding is something to verify, not a verdict.

---

## Tuning noise with the allowlist

On first run, `allowlist.txt` is created with common ad, CDN, OCSP and telemetry domains. Any domain that equals or ends with a listed suffix is treated as noise: it is excluded from detections and moved into collapsed sections.

```text
# one suffix per line
ocsp.digicert.com
googlesyndication.com
doubleclick.net
```

Edit it to fit your environment. Unknown destinations stay visible by default.

---

## Screenshots

### Findings
![genral and excutive summary](screenshots/1.png)

### Internal conversations
![Overview](screenshots/2.png)

---

## How it works

1. One streaming `tshark` pass reads every packet and builds flows (TCP by stream, UDP by stream with separate bursts), DNS, HTTP and TLS records. Memory stays flat on large captures.
2. If the file is pcapng, process records and per-packet process IDs are read directly from it.
3. Each flow gets its direction (first SYN) and its domain name (own SNI, own Host, or that client's latest DNS answer).
4. A second, targeted `tshark` pass fetches only the HTTP bodies worth checking (candidate downloads and outside POSTs). Files are hashed and identified by content.
5. Detection rules run over the correlated data; the event chain links each host's later activity to its starting point.
6. Results are rendered to HTML and Markdown, and the evidence tables are saved under `raw/`.

The input file is only ever read.

---

## Limitations

- Encrypted payloads (TLS, QUIC) are not decrypted; analysis of that traffic relies on metadata (SNI, JA3, sizes, timing).
- File extraction covers cleartext HTTP/1.x only. Content carried over other protocols or raw TCP streams is not extracted yet.
- Process information exists only for the machine that recorded the capture, and only when it was recorded with Wireshark 5 `--process-info`. Windows can attribute a few packets of a connection to the wrong process.
- IPv6 is analyzed only with `--ipv6`.
- Being later in time does not prove one event caused another; the event chain states why each event is linked so the analyst can judge.
- Detection thresholds are intentionally simple and may produce false positives or miss slow, jittered or low-volume activity.

---

## Roadmap

- Stream hunting: pull the content of suspicious TCP streams and POST bodies into `raw/`
- Optional PCAP time-window filtering
- Custom rule file (YAML/JSON) instead of editing the source
- Optional offline enrichment (e.g. local GeoIP/ASN databases)
- Unit tests with synthetic captures

Contributions and ideas are welcome. Open an issue or a pull request.
