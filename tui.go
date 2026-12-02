package main

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ============================ HOW TO USE SCREEN ============================
//
// Domain code must define these package-level variables:
//   howtoWarning string      — the LEGAL & ETHICAL WARNING text
//   howtoSteps   []string    — numbered HOW TO USE steps
//   howtoNav     []string    — NAVIGATION key descriptions
//   howtoReq     []string    — REQUIREMENTS list
//   howtoNotes   []string    — feature / protocol notes
// and a func analyze(src string, demo bool) *Report.

func showHowto() {
	clear()
	banner()
	fmt.Println()
	fmt.Println("  " + col("╔══════════════════════════════════════════════════════════════╗", DR))
	fmt.Println("  " + col("║  ", DR) + col("HOW TO USE — "+APPNAME, CY+B) + col(strings.Repeat(" ", max(0, 48-len(APPNAME)))+"║", DR))
	fmt.Println("  " + col("╚══════════════════════════════════════════════════════════════╝", DR))

	sectionHead("LEGAL & ETHICAL WARNING")
	for _, l := range wrapText(howtoWarning, 66) {
		fmt.Println("  " + col(l, YLW))
	}

	sectionHead("HOW TO USE")
	for i, s := range howtoSteps {
		fmt.Printf("   %s %s\n", col(fmt.Sprintf("%2d.", i+1), CY+B), col(s, W))
	}

	sectionHead("REQUIREMENTS")
	for _, s := range howtoReq {
		fmt.Println("   " + col("- ", DR) + col(s, GY))
	}

	sectionHead("FEATURE / PROTOCOL NOTES")
	for _, s := range howtoNotes {
		for _, l := range wrapText(s, 64) {
			fmt.Println("   " + col(l, W))
		}
	}
	fmt.Println()
	line(64)
	fmt.Println("  " + col("MITRE ATT&CK : ", DIM) + col(MITREID, R))
	fmt.Println("  " + col("Export formats: txt · md · json · csv · sarif", GY))
}

// printHowto renders the same content for the --howto CLI flag (no screen clear).
func printHowto() {
	savedNo := noColor
	_ = savedNo
	fmt.Println(APPNAME + " — HOW TO USE")
	fmt.Println(strings.Repeat("=", 64))
	fmt.Println("\n[LEGAL & ETHICAL WARNING]")
	for _, l := range wrapText(howtoWarning, 70) {
		fmt.Println("  " + l)
	}
	fmt.Println("\n[HOW TO USE]")
	for i, s := range howtoSteps {
		fmt.Printf("  %2d. %s\n", i+1, s)
	}
	fmt.Println("\n[NAVIGATION]")
	for _, s := range howtoNav {
		fmt.Println("  * " + s)
	}
	fmt.Println("\n[REQUIREMENTS]")
	for _, s := range howtoReq {
		fmt.Println("  - " + s)
	}
	fmt.Println("\n[FEATURE / PROTOCOL NOTES]")
	for _, s := range howtoNotes {
		for _, l := range wrapText(s, 70) {
			fmt.Println("  " + l)
		}
	}
	fmt.Println("\nMITRE ATT&CK: " + MITREID)
	fmt.Println("Export formats: txt md json csv sarif")
}

// ============================ GENERIC HANDLERS ============================

func showReport(r *Report) {
	sortFindings(r.Findings)
	for _, s := range r.Stats {
		info(s.K + " : " + s.V)
	}
	for _, t := range r.Tables {
		if len(t.Rows) == 0 {
			continue
		}
		sectionHead(t.Title)
		shown := t.Rows
		if len(shown) > 40 {
			shown = shown[:40]
		}
		table(t.Headers, shown)
		if len(t.Rows) > 40 {
			info(fmt.Sprintf("... %d more rows (use --output for full export)", len(t.Rows)-40))
		}
	}
	if len(r.Findings) > 0 {
		sectionHead(fmt.Sprintf("FINDINGS (%d)", len(r.Findings)))
		for _, f := range r.Findings {
			fmt.Printf("   %s %s %s\n", col("["+f.Sev+"]", sevColor(f.Sev)), col(f.Title, W), col("("+f.ID+")", GY))
			fmt.Println("      " + col(f.Desc, GY))
			if len(f.Mitre) > 0 {
				fmt.Println("      " + col("MITRE: "+strings.Join(f.Mitre, ", "), DIM))
			}
		}
	}
	sectionHead("POSTURE GRADE")
	gc := GRN + B
	if r.Score < 70 {
		gc = YLW
	}
	if r.Score < 60 {
		gc = R + B
	}
	fmt.Println("   " + col(r.Grade, gc) + col(fmt.Sprintf("   (%d/100)", r.Score), GY))
}

func handleRunFile() {
	p := prompt("capture / input file path")
	if p == "" {
		warnMsg("no path given")
		return
	}
	r := analyze(p, false, "")
	lastReport = r
	showReport(r)
}

func handleRunDemo() {
	info("running self-contained synthetic demo...")
	r := analyze("", true, "")
	lastReport = r
	showReport(r)
}

func handleExport() {
	r := lastReport
	if r == nil {
		p := prompt("input file (blank = demo)")
		if p == "" {
			r = analyze("", true, "")
		} else {
			r = analyze(p, false, "")
		}
	}
	f := prompt("format [txt/md/json/csv/sarif]")
	if f == "" {
		f = "txt"
	}
	out := prompt("output file (blank = screen)")
	data := render(r, f)
	if out == "" {
		fmt.Println(data)
	} else {
		if err := os.WriteFile(out, []byte(data), 0644); err != nil {
			errMsg("write failed: " + err.Error())
		} else {
			okMsg("wrote " + out + " (" + f + ")")
		}
	}
}

func handleHowto() { showHowto() }

// menuEntry binds a label to a handler for the interactive TUI.
type menuEntry struct {
	Label string
	Desc  string
	Fn    func()
}

func interactive() {
	for {
		items := make([]menuItem, len(menuDef))
		for i, m := range menuDef {
			items[i] = menuItem{key: fmt.Sprintf("%02d", i+1), name: m.Label, desc: m.Desc, clr: CY + B}
		}
		ch := menu(TAGLINE, items)
		switch ch {
		case "00", "0", "q", "quit", "exit":
			clear()
			banner()
			okMsg("Session closed. Stay ethical. — owlsec.org")
			return
		case "":
			continue
		case "h", "H", "help", "?":
			tuiHelp()
			continue
		}
		n, err := strconv.Atoi(ch)
		if err != nil || n < 1 || n > len(menuDef) {
			errMsg("invalid selection")
			pause()
			continue
		}
		clear()
		banner()
		menuDef[n-1].Fn()
		pause()
	}
}

// ---------- interactive handlers ----------

func handleEapTypes() {
	sectionHead("EAP Method Registry (subset)")
	var keys []int
	for k := range eapTypes {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	rows := [][]string{}
	for _, k := range keys {
		m := eapTypes[k]
		s := "ok"
		if m.Weak {
			s = "WEAK"
		}
		rows = append(rows, []string{strconv.Itoa(k), m.Name, s})
	}
	table([]string{"Type", "Method", "Strength"}, rows)
}

func handleEapolTypes() {
	sectionHead("EAPOL Packet Types")
	var keys []int
	for k := range eapolType {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	rows := [][]string{}
	for _, k := range keys {
		rows = append(rows, []string{strconv.Itoa(k), eapolType[k]})
	}
	table([]string{"Type", "Name"}, rows)
}

var menuDef = []menuEntry{
	{"Analyze EAPOL capture", "pcap/pcapng/hex: sessions, PMKID, EAP", handleRunFile},
	{"Run synthetic demo", "PSK + PMKID, failed client, wired LEAP", handleRunDemo},
	{"EAP method registry", "Method types and their strength", handleEapTypes},
	{"EAPOL packet types", "802.1X packet-type reference", handleEapolTypes},
	{"Export last report", "txt / md / json / csv / sarif", handleExport},
	{"Self-test", "Parser and detector checks", func() { runSelfTest() }},
}

var howtoWarning = "OEAPOL is for AUTHORIZED 802.1X/WPA analysis only. Only analyze captures from networks you own or are permitted to test. Capturing authentication traffic of others may be illegal. This tool is OFFLINE and sends nothing."

var howtoSteps = []string{
	"Capture EAPOL frames (ethertype 0x888E) on an authorized engagement, e.g. with tcpdump/airodump.",
	"Run OEAPOL with no arguments for the TUI, or 'OEAPOL --pcap auth.pcap' for CLI mode.",
	"Choose 'Analyze EAPOL capture', or 'Run synthetic 802.1X demo' to see a full flow.",
	"Review the EAPOL/EAP Frames, EAP Methods and 4-Way Handshake tables.",
	"Read FINDINGS: crackable handshake pairs, exposed PMKIDs, failed-auth bursts, weak EAP methods, leaked identities, TKIP.",
	"Export with 'Export report' or '--format sarif --output eapol.sarif'.",
}

var howtoNav = []string{
	"[01] Analyze a capture  — sessions, M1–M4, PMKID, EAP methods, identities",
	"[02] Demo  — PSK network with PMKID, a failing client, wired 802.1X with LEAP",
	"[03] EAP registry  — method type reference with strength",
	"[04] EAPOL types  — packet-type reference",
	"[05] Export last report / [06] Self-test / [07] HOW TO USE / [0] Exit",
}

var howtoReq = []string{
	"A pcap/pcapng or hex dump containing EAPOL frames.",
	"No privileges required for analysis — it is offline.",
	"Link types: 802.11, radiotap, PPI, Ethernet (+VLAN), Linux SLL; hex input may be raw EAPOL or LLC/Ethernet-wrapped.",
	"Beacons in the capture tell PSK from SAE/802.1X networks, so non-crackable handshakes are not flagged.",
}

var howtoNotes = []string{
	"EAPOL header: version(1) type(1) length(2). Type 0 is EAP-Packet, type 3 is EAPOL-Key (the 4-way handshake).",
	"EAP methods: EAP-MD5 and LEAP are broken; MSCHAPv2 is crackable without a validated tunnel; EAP-TLS is strong.",
	"The 4-way handshake is classified by Key Information bits plus the nonce (M4 carries a zero nonce).",
	"Crackable pairs need the same session: M1+M2 share a replay counter, M3 = M2 + 1. A PMKID in M1 alone is enough.",
	"Capturing M1+M2 is enough for an offline PSK dictionary attack (OHandshake exports it for hashcat -m 22000).",
	"EAPOL-Key version 1 = WPA/TKIP (deprecated); version 2 = WPA2/CCMP; version 3 = AES-128-CMAC.",
}
