<h1 align="center">🦉 OEAPOL</h1>

<p align="center"><b>EAPOL/802.1X Analyzer</b><br/>
4-Way Handshakes · PMKID · EAP Methods · Weak-Auth · Grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OWireless-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OWireless"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OEAPOL/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only captures from networks you own or have
> explicit written permission to test. OEAPOL reads capture files offline; it never
> transmits. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OEAPOL is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OEAPOL is an offline **EAPOL / 802.1X analyzer** written in Go. It reads pcap and
pcapng captures (802.11 with radiotap / PPI, Ethernet / VLAN, Linux cooked, or raw
EAPOL hex), rebuilds WPA / WPA2 4-way handshakes (M1–M4), and reports what an
attacker could do with them: crackable handshake pairs, PMKIDs, the EAP methods
and any leaked identities in use, and weak configurations (EAP-MD5, LEAP, MSCHAPv2,
TKIP, WPA2/WPA3-transition PSK) and failed-auth bursts. Every capture is graded
from A+ to F and findings carry MITRE ATT&CK tags. Reports export as `txt`,
Markdown, JSON, CSV or SARIF. Everything runs from an interactive menu, or straight
from the command line for scripts and CI.

---

## 💭 Why I built this

When you pull an 802.1X or WPA capture off the wire, the interesting parts are
scattered across dozens of frames: a key message here, a PMKID there, an EAP
identity in the clear somewhere else. I wanted a tool that reassembles the whole
authentication story from a capture — which handshakes are complete and crackable,
which EAP methods are weak, whose identity leaked — and explains it offline, without
ever touching a radio. That is OEAPOL.

— Khaled.s.Haddad

---

## ✨ Features

- **Handshake reconstruction** — rebuilds WPA / WPA2 4-way handshakes (M1–M4) and
  identifies the complete, crackable pairs
- **PMKID extraction** — pulls PMKIDs from the first key message for offline analysis,
  with `--export-22000 FILE` to write the hashcat `WPA*01*` PMKID lines (the clientless
  attack OEAPOL specialises in) for an offline PSK audit against your own wordlist
- **EAP insight** — lists EAP methods in use and surfaces leaked identities
- **Weak-config detection** — EAP-MD5, LEAP, MSCHAPv2, TKIP, WPA2/WPA3-transition PSK
  and failed-authentication bursts
- **Broad input support** — pcap / pcapng with radiotap, PPI, Ethernet / VLAN and
  Linux cooked headers, or raw EAPOL hex
- **Targeting** — filter to frames involving a given AP / client / BSSID
- **Posture grading** from A+ to F with MITRE ATT&CK tagging (T1557, T1040)
- **Reports** as `txt`, `md`, `json`, `csv` or `sarif`
- **Batch mode** — `--batch DIR` analyses every capture in a folder into one
  aggregate posture table, with optional per-file reports via `--output DIR`
- **CI severity gate** — `--fail-on critical|high|medium|low` exits non-zero when any
  finding reaches that severity
- **Interactive menu** with an in-app help / legal page, a demo and a self-test
- Standard library only — no third-party modules, a single static binary

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OEAPOL` from the
[v2.0.0 release](https://github.com/owlsecx/OEAPOL/releases/tag/v2.0.0):

```bash
chmod +x OEAPOL
./OEAPOL
```

**From source:**

```bash
git clone https://github.com/owlsecx/OEAPOL.git
cd OEAPOL
go build -o OEAPOL .
./OEAPOL
# or install it into your Go bin directory:
go install github.com/owlsecx/OEAPOL@latest
```

---

## 🚀 Usage

Launch `OEAPOL` with no arguments for the interactive menu, or drive it from the
command line. It reads capture files offline and never transmits:

```bash
# analyse a Wi-Fi handshake capture
OEAPOL --input handshake.pcapng

# focus on frames involving one device
OEAPOL --input wifi.pcap --target aa:bb:cc:11:22:33

# analyse a wired 802.1X capture and write JSON
OEAPOL --input wired-8021x.pcap --format json --output eapol.json

# write a SARIF report for CI
OEAPOL --input wifi.pcap --format sarif --output eapol.sarif

# feed raw EAPOL hex
OEAPOL --input frames.hex

# see it work on a synthetic dataset
OEAPOL --demo --format md

# export hashcat -m 22000 PMKID (WPA*01*) lines for an offline PSK audit
OEAPOL --input wifi.pcap --export-22000 pmkid.22000
# then:  hashcat -m 22000 pmkid.22000 wordlist.txt

# analyse every capture in a directory into one posture table
OEAPOL --batch ./captures

# CI gate: exit non-zero if any finding is HIGH or worse
OEAPOL --input wifi.pcap --fail-on high
```

Run `OEAPOL --help` for every flag, and `--howto` for the legal / usage guide.

---

## 🗂️ Project layout

```
main.go        command-line entry point, flag handling and usage
ui.go          terminal colours, banner, prompts, menu and tables
report.go      finding model, A+..F grading and txt/md/json/csv/sarif export
util.go        MAC formatting, text wrapping and small helpers
capture.go     pcap / pcapng / hex capture loading and radiotap stripping
eapol.go       EAPOL / EAP / 802.1X parsing, handshakes, RSN AKMs and sessions
analyze.go     frame analysis and EAPOL finding generation
tui.go         interactive menu, how-to screen and report display
help.go        in-app help pages
selftest.go    synthetic capture builder and built-in self-tests
```

---

## 🔍 Transparency

OEAPOL is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in, and no
transmission.** It uses only the Go standard library, reads the capture files you
give it, and writes a report only when you ask for one — it never opens a radio or a
socket. Verify it yourself — read `eapol.go` and `analyze.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OEAPOL/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
