package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OEAPOL analyses 802.1X / EAPOL authentication traffic from capture files. For Wi-Fi WPA/WPA2-PSK it rebuilds every 4-way handshake (M1-M4), pairs messages from the same session, and reports which handshakes and PMKIDs are complete enough to be cracked offline. For enterprise / wired 802.1X it lists the EAP methods used, flags weak ones (EAP-MD5, LEAP, MSCHAPv2 without a validated tunnel) and shows identities leaked in clear text. It also flags failed-authentication bursts and old WPA/TKIP.",
	"Beacons in the capture tell PSK networks from SAE (WPA3) and 802.1X networks, so handshakes that cannot be cracked are not flagged.",
}

var owlHelpFlow = []string{
	"Type the number of an option (1 or 01) and press Enter. Start with [01] and give it a capture, or try [02] to see a full example. [H] opens this help, [0] or q quits.",
	"Accepted input: pcap / pcapng (802.11, radiotap, PPI, Ethernet + VLAN, Linux SLL) or a text file with EAPOL frames as hex.",
}

var owlHelpMenu = []owlHelpItem{
	{"01", "Analyze EAPOL capture: enter the capture path. Shows the EAPOL/EAP frame table, the EAP methods, the 4-way handshake table per AP/client, and findings with a grade."},
	{"02", "Run synthetic demo: a PSK network with a PMKID, a client that keeps failing, and wired 802.1X using LEAP."},
	{"03", "EAP method registry: EAP type numbers (PEAP, TTLS, TLS, MD5, LEAP ...) and how strong each one is."},
	{"04", "EAPOL packet types: reference of the 802.1X packet types (EAP-Packet, Start, Logoff, Key ...)."},
	{"05", "Export last report: choose txt, md, json, csv or sarif and an output file (blank = print to screen). If nothing was analysed yet, you are asked for an input file first (blank = demo)."},
	{"06", "Self-test: parser and detector checks."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "M1+M2 of the same session, or a PMKID in M1 alone, is enough for an offline PSK dictionary test. Use OHandshake to export it for hashcat -m 22000."},
	{"*", "--target MAC limits the report to one AP or client (a partial MAC is fine, e.g. aa:bb:cc)."},
	{"*", "Record in monitor mode on the AP's channel, then reconnect a client you own so the handshake is captured."},
	{"*", "The legal notes and protocol details are on page 3."},
}

func owlHelpCLI() {
	usage()
	pause()
	showHowto()
}
