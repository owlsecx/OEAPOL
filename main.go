// OEAPOL — EAPOL/802.1X Analyzer
// OWL Security Tools · Batch 3 (Wireless)
// Author : khaled.s.haddad    Website : owlsec.org
// Language: Go (stdlib only, CGO disabled, static). Authorized testing use only.
//
// This tool performs OFFLINE analysis of wireless protocol artifacts (pcap, hex,
// CSV, IQ, NMEA, LDIF-style captures). It never touches a live radio. All parsing,
// frame dissection, scoring and reporting runs purely on supplied files.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

const APPNAME = "OEAPOL"

const SUITE = "Owl Wireless Suite"

const TAGLINE = "EAPOL/802.1X Analyzer"

const SUBLINE = "Sessions · M1–M4 · PMKID · Crackable Pairs · EAP Methods · Identities · Grade"

const CATEGORY = "OWireless"

const VERSION = "2.0.0"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

var lastReport *Report

// ============================ CLI / MAIN ============================

func usage() {
	banner()
	sec := func(t string) { fmt.Println("  " + col(t, CY+B)) }
	sec("USAGE")
	fmt.Println("    " + APPNAME + " [flags]            (no flags → interactive TUI)")
	fmt.Println()
	sec("DESCRIPTION")
	fmt.Println("    EAPOL / 802.1X analyzer. Rebuilds WPA/WPA2 4-way handshakes (M1-M4),")
	fmt.Println("    finds crackable handshake pairs and PMKIDs, lists EAP methods and leaked")
	fmt.Println("    identities, flags weak EAP (MD5, LEAP, MSCHAPv2), TKIP and failed-auth bursts.")
	fmt.Println()
	sec("INPUT")
	fmt.Println("    --input FILE     pcap / pcapng (802.11, radiotap, PPI, Ethernet/VLAN, SLL) or EAPOL hex")
	fmt.Println("    --pcap FILE      alias for --input")
	fmt.Println("    --path FILE      alias for --input")
	fmt.Println("    --target MAC     only frames whose AP/client/BSSID contains MAC (substring)")
	fmt.Println()
	sec("REPORTING")
	fmt.Println("    --format FMT     txt | md | json | csv | sarif (default txt)")
	fmt.Println("    --output FILE    write report to FILE instead of stdout")
	fmt.Println("    --batch DIR      analyze every capture in a directory (aggregate table)")
	fmt.Println("    --fail-on SEV    CI gate: exit 2 if any finding >= critical|high|medium|low")
	fmt.Println("    --export-22000 F write hashcat 22000 PMKID (WPA*01*) lines to file F")
	fmt.Println("    --no-color       disable ANSI colors")
	fmt.Println()
	sec("GENERAL")
	fmt.Println("    --demo           run built-in synthetic dataset")
	fmt.Println("    --howto          print the HOW TO USE guide (legal, steps, protocol notes)")
	fmt.Println("    --selftest       run built-in self-tests (exit 0/1)")
	fmt.Println("    --version        print version and exit")
	fmt.Println("    -h, --help       show this help")
	fmt.Println()
	sec("EXAMPLES")
	fmt.Println("    " + APPNAME + " --input handshake.pcapng")
	fmt.Println("    " + APPNAME + " --input wifi.pcap --target aa:bb:cc:11:22:33")
	fmt.Println("    " + APPNAME + " --input wired-8021x.pcap --format json --output eapol.json")
	fmt.Println("    " + APPNAME + " --input wifi.pcap --format sarif --output eapol.sarif")
	fmt.Println("    " + APPNAME + " --input frames.hex")
	fmt.Println("    " + APPNAME + " --demo --format md")
	fmt.Println()
	fmt.Println("  " + col("MITRE", CY+B) + "  " + MITREID)
	line(66)
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func main() {
	flag.Usage = usage
	versionF := flag.Bool("version", false, "print version")
	howtoF := flag.Bool("howto", false, "print HOW TO USE guide")
	demoF := flag.Bool("demo", false, "run synthetic demo")
	formatF := flag.String("format", "txt", "output format")
	outputF := flag.String("output", "", "output file")
	inputF := flag.String("input", "", "input file")
	pcapF := flag.String("pcap", "", "capture file")
	targetF := flag.String("target", "", "target selector")
	pathF := flag.String("path", "", "input file alias")
	ncF := flag.Bool("no-color", false, "disable colors")
	selfF := flag.Bool("selftest", false, "run self-tests")
	batchF := flag.String("batch", "", "analyze every capture in a directory")
	failOnF := flag.String("fail-on", "", "CI gate: exit 2 if any finding >= critical|high|medium|low")
	export22000F := flag.String("export-22000", "", "write hashcat 22000 PMKID (WPA*01*) lines to FILE")
	flag.Parse()

	if *ncF {
		noColor = true
	}
	if *versionF {
		fmt.Printf("%s v%s — %s\n", APPNAME, VERSION, SUITE)
		fmt.Printf("Author : %s\nWebsite: %s\n", AUTHOR, WEBSITE)
		fmt.Println("Build  : Go stdlib, static (CGO disabled)")
		return
	}
	if *howtoF {
		printHowto()
		return
	}
	if *selfF {
		if !runSelfTest() {
			os.Exit(1)
		}
		return
	}
	if failRank(*failOnF) < 0 {
		errMsg("--fail-on must be one of: critical|high|medium|low|none")
		os.Exit(2)
	}
	if *batchF != "" {
		os.Exit(runBatch(*batchF, *formatF, *outputF, *failOnF))
	}
	if *export22000F != "" {
		esrc := firstNonEmpty(*inputF, *pcapF, *pathF)
		if esrc == "" && !*demoF {
			errMsg("--export-22000 requires --input FILE (or --demo)")
			os.Exit(2)
		}
		os.Exit(exportPMKID22000(esrc, *demoF, *export22000F))
	}
	src := firstNonEmpty(*inputF, *pcapF, *pathF)
	if src == "" && !*demoF {
		interactive()
		return
	}
	var r *Report
	if *demoF {
		r = analyze("", true, *targetF)
	} else {
		r = analyze(src, false, *targetF)
	}
	if strings.TrimSpace(*targetF) != "" {
		r.note("MAC filter: " + *targetF)
	}
	out := render(r, *formatF)
	if *outputF != "" {
		if err := os.WriteFile(*outputF, []byte(out), 0644); err != nil {
			fmt.Fprintln(os.Stderr, "write error:", err)
			os.Exit(1)
		}
		fmt.Printf("%s: wrote %s report to %s\n", APPNAME, *formatF, *outputF)
		if code := gateExit(r, *failOnF); code != 0 {
			warnMsg("--fail-on " + *failOnF + ": threshold met — exiting non-zero for CI.")
			os.Exit(code)
		}
		return
	}
	fmt.Print(out)
	if code := gateExit(r, *failOnF); code != 0 {
		warnMsg("--fail-on " + *failOnF + ": threshold met — exiting non-zero for CI.")
		os.Exit(code)
	}
}
