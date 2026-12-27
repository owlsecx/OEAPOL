package main

// export22000.go — write hashcat -m 22000 PMKID lines (WPA*01*) for every
// session that exposes a PMKID with a known ESSID, for an offline PSK audit.
// OEAPOL does not retain raw EAPOL/MIC bytes, so it exports the PMKID (WPA*01*)
// material it specialises in; use OHandshake for full EAPOL (WPA*02*) export.
// Authorized testing only.

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// flag22000 holds the --export-22000 output path.
var flag22000 string

// gatherSessions reloads a capture (or the demo) and rebuilds EAPOL sessions
// plus the beacon SSID map, reusing the same parsers as analyze().
func gatherSessions(src string, demo bool) ([]*session, map[string]bssInfo, error) {
	var frames []CapFrame
	var err error
	if demo {
		frames, _, err = decodeCapture(demoCapture())
	} else {
		frames, _, err = loadCapture(src)
	}
	if err != nil {
		return nil, nil, err
	}
	nets := beaconAKMs(frames)
	var efs []EapolFrame
	for _, p := range extractEapol(frames) {
		efs = append(efs, parseEapol(p))
	}
	return buildSessions(efs), nets, nil
}

// exportPMKID22000 writes WPA*01* PMKID lines to path. Returns an exit code.
func exportPMKID22000(src string, demo bool, path string) int {
	sessions, nets, err := gatherSessions(src, demo)
	if err != nil {
		errMsg(err.Error())
		return 1
	}
	var sb strings.Builder
	n, noSSID := 0, 0
	for _, s := range sessions {
		if s.PMKID == nil {
			continue
		}
		essid := nets[s.AP].SSID
		if essid == "" {
			noSSID++
			continue
		}
		// WPA*01*PMKID*MACAP*MACSTA*ESSID*** (PMKID handshake type)
		sb.WriteString(fmt.Sprintf("WPA*01*%s*%s*%s*%s***\n",
			hex.EncodeToString(s.PMKID),
			strings.ReplaceAll(s.AP, ":", ""),
			strings.ReplaceAll(s.STA, ":", ""),
			hex.EncodeToString([]byte(essid))))
		n++
	}
	if n == 0 {
		if noSSID > 0 {
			warnMsg(fmt.Sprintf("%d PMKID(s) found but ESSID unknown (no beacon in capture) — cannot build a 22000 line.", noSSID))
		} else {
			warnMsg("No PMKID material to export (WPA*01* needs a PMKID in message 1).")
		}
		return 0
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0644); err != nil {
		errMsg(err.Error())
		return 1
	}
	abs, _ := filepath.Abs(path)
	okMsg(fmt.Sprintf("%d PMKID 22000 (WPA*01*) line(s) written: %s", n, abs))
	info("Audit offline with:  hashcat -m 22000 " + filepath.Base(path) + " wordlist.txt")
	return 0
}
