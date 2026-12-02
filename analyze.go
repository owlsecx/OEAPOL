package main

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

func analyzeFrames(r *Report, capFrames []CapFrame, filter string) {
	pkts := extractEapol(capFrames)
	nets := beaconAKMs(capFrames)
	var frames []EapolFrame
	for _, p := range pkts {
		f := parseEapol(p)
		if filter != "" && !strings.Contains(strings.ToLower(f.Src+f.Dst+f.BSSID), strings.ToLower(filter)) {
			continue
		}
		frames = append(frames, f)
	}
	r.stat("captured frames", strconv.Itoa(len(capFrames)))
	r.stat("EAPOL frames", strconv.Itoa(len(frames)))
	if len(frames) == 0 {
		r.add(Finding{ID: "EAPOL-NONE", Title: "No EAPOL frames", Sev: SevInfo, Desc: "No valid 802.1X/EAPOL PDUs were found in the input (802.11 data, Ethernet/VLAN, Linux SLL or raw EAPOL are recognised).", Mitre: []string{}})
		return
	}
	ft := Table{Title: "EAPOL/EAP Frames", Headers: []string{"#", "From", "To", "Type", "EAP", "Method / HS", "KeyVer", "Replay", "Notes"}}
	for _, f := range frames {
		code, what, kv, rc, notes := "", f.EapMeth, "", "", ""
		if f.Type == 0 {
			code = eapCode[f.EapCode]
			if f.Identity != "" {
				notes = "identity=" + f.Identity
			}
		}
		if f.Type == 3 {
			kv, rc = strconv.Itoa(f.KeyVer), strconv.FormatUint(f.ReplayCtr, 10)
			if f.HandshakeM > 0 {
				what = "M" + strconv.Itoa(f.HandshakeM)
			} else {
				what = "group key"
			}
			if f.PMKID != nil {
				notes = "PMKID " + hex.EncodeToString(f.PMKID)[:12] + "…"
			}
		}
		ft.Rows = append(ft.Rows, []string{strconv.Itoa(f.Index), f.Src, f.Dst, f.TypeStr, code, what, kv, rc, notes})
	}
	r.addTable(ft)
	sessions := buildSessions(frames)
	r.stat("sessions", strconv.Itoa(len(sessions)))
	st := Table{Title: "Sessions (authenticator ↔ supplicant)", Headers: []string{"AP / Authenticator", "SSID", "AKM", "Client", "M1", "M2", "M3", "M4", "PMKID", "Crackable pairs", "EAP ok/fail"}}
	for _, s := range sessions {
		n := nets[s.AP]
		st.Rows = append(st.Rows, []string{s.AP, n.SSID, strings.Join(n.AKMs, "+"), s.STA, strconv.Itoa(s.M[1]), strconv.Itoa(s.M[2]), strconv.Itoa(s.M[3]), strconv.Itoa(s.M[4]),
			yn(s.PMKID != nil), strings.Join(s.Pairs, ", "), fmt.Sprintf("%d/%d", s.EapOK, s.EapFail)})
	}
	r.addTable(st)
	eapolFindings(r, frames, sessions, nets)
}

func eapolFindings(r *Report, frames []EapolFrame, sessions []*session, nets map[string]bssInfo) {
	// weak EAP methods offered or accepted
	methods := map[int][]string{}
	for _, s := range sessions {
		for t := range s.Methods {
			methods[t] = append(methods[t], s.STA)
		}
	}
	var mk []int
	for t := range methods {
		mk = append(mk, t)
	}
	sort.Ints(mk)
	mt := Table{Title: "EAP Methods Observed", Headers: []string{"Type", "Method", "Strength", "Note"}}
	for _, t := range mk {
		m, ok := eapTypes[t]
		if !ok {
			m = eapMethod{Name: fmt.Sprintf("EAP-Type-%d", t)}
		}
		mt.Rows = append(mt.Rows, []string{strconv.Itoa(t), m.Name, map[bool]string{true: "WEAK", false: "ok"}[m.Weak], m.Note})
		if ok && m.Weak {
			sev := SevHigh
			if t == 17 || t == 4 {
				sev = SevCrit
			}
			r.add(Finding{ID: fmt.Sprintf("EAPOL-WEAK-EAP-%d", t), Title: "Weak EAP method: " + m.Name, Sev: sev,
				Desc: fmt.Sprintf("%s was negotiated by %d client(s). %s", m.Name, len(uniqueStrs(methods[t])), m.Note),
				Loc:  strings.Join(uniqueStrs(methods[t]), ", "), Mitre: []string{"T1557", "T1110"},
				Rec: "Migrate to EAP-TLS (mutual certificates) or PEAP/TTLS with strict server-certificate validation."})
		}
	}
	if len(mt.Rows) > 0 {
		r.addTable(mt)
	}
	// cleartext identities
	var ids []string
	for _, f := range frames {
		if f.Identity != "" && !strings.HasPrefix(strings.ToLower(f.Identity), "anonymous") {
			ids = append(ids, f.Identity)
		}
	}
	if ids = uniqueStrs(ids); len(ids) > 0 {
		r.add(Finding{ID: "EAPOL-IDENTITY", Title: "Real usernames sent as cleartext EAP-Identity", Sev: SevLow,
			Desc:  fmt.Sprintf("%d identity(ies) disclosed in the outer EAP-Identity response: %s", len(ids), strings.Join(firstN(ids, 8), ", ")),
			Mitre: []string{"T1040", "T1589.001"}, Rec: "Use an anonymous outer identity (anonymous@realm) on every supplicant profile."})
	}
	// per session: offline-crackable material, PMKID, failures, TKIP
	var crack, pmkid, fails []string
	var notPSK []string
	for _, s := range sessions {
		cls := akmClass(nets[s.AP].AKMs)
		label := s.AP + " ↔ " + s.STA
		if ss := nets[s.AP].SSID; ss != "" {
			label = fmt.Sprintf("%q %s", ss, label)
		}
		psk := cls == "psk" || cls == "psk+sae" || cls == ""
		if len(s.Pairs) > 0 {
			if psk {
				note := ""
				if s.M[3] == 0 {
					note = " (unconfirmed: no M3 — the AP may have rejected this client's key)"
				}
				crack = append(crack, label+": "+strings.Join(s.Pairs, ", ")+note)
			} else {
				notPSK = append(notPSK, label+" ("+cls+")")
			}
		}
		if s.PMKID != nil && psk {
			pmkid = append(pmkid, label)
		}
		if s.M[1] >= 3 && s.M[3] == 0 && s.M[2] > 0 {
			fails = append(fails, fmt.Sprintf("%s: %d×M1, %d×M2, no M3", label, s.M[1], s.M[2]))
		}
		if s.EapFail >= 3 {
			fails = append(fails, fmt.Sprintf("%s: %d EAP-Failure", label, s.EapFail))
		}
	}
	unknownAKM := ""
	if len(nets) == 0 {
		unknownAKM = " No beacons were captured, so the network type is unknown — this applies if it uses WPA/WPA2-PSK."
	}
	if len(crack) > 0 {
		r.add(Finding{ID: "EAPOL-HANDSHAKE", Title: "Offline-crackable 4-way handshake captured", Sev: SevHigh,
			Desc: "Matching handshake messages from the same session are present — enough to test PSK guesses offline with no further contact with the network." + unknownAKM,
			Loc:  strings.Join(firstN(crack, 6), "; "), Mitre: []string{"T1557", "T1110.002"},
			Rec: "Use a long random passphrase (≥20 chars) or move to WPA3-SAE / 802.1X; treat this capture as sensitive."})
	}
	if len(pmkid) > 0 {
		r.add(Finding{ID: "EAPOL-PMKID", Title: "PMKID exposed in message 1 (clientless attack)", Sev: SevHigh,
			Desc: "The AP includes a PMKID in M1. An attacker only needs to associate once — no client and no deauthentication — to obtain material for an offline PSK attack." + unknownAKM,
			Loc:  strings.Join(firstN(pmkid, 6), "; "), Mitre: []string{"T1110.002"},
			Rec: "Disable PMKID caching for PSK networks (vendor option) or move to WPA3-SAE; use a long random passphrase."})
	}
	if len(notPSK) > 0 {
		r.add(Finding{ID: "EAPOL-HANDSHAKE-SAFE", Title: "Handshakes on non-PSK networks", Sev: SevInfo,
			Desc: "Complete handshakes were captured on SAE/802.1X/OWE networks; their keys do not derive from a guessable passphrase, so they are not offline-crackable.",
			Loc:  strings.Join(firstN(notPSK, 6), "; ")})
	}
	if len(fails) > 0 {
		r.add(Finding{ID: "EAPOL-FAILED-AUTH", Title: "Repeated failed authentications", Sev: SevMed,
			Desc: "Handshakes repeatedly stop after M2 (the AP rejected the MIC — wrong passphrase) or EAP keeps failing: consistent with online password guessing or a misconfigured client.",
			Loc:  strings.Join(firstN(fails, 6), "; "), Mitre: []string{"T1110"},
			Rec: "Check AP logs for the client MAC; rate-limit or block it; confirm the client's stored credentials."})
	}
	for _, s := range sessions {
		if s.M3Resend > 0 {
			r.add(Finding{ID: "EAPOL-M3-RETRANSMIT", Title: "Message 3 retransmitted", Sev: SevInfo,
				Desc:  fmt.Sprintf("M3 was retransmitted %d time(s) between %s and %s. Unpatched clients reinstall the PTK on a repeated M3 (KRACK, CVE-2017-13077); ensure clients are patched.", s.M3Resend, s.AP, s.STA),
				Mitre: []string{"T1557"}})
			break
		}
	}
	vers := map[int]bool{}
	for _, f := range frames {
		if f.Type == 3 {
			vers[f.KeyVer] = true
		}
	}
	if vers[1] {
		r.add(Finding{ID: "EAPOL-TKIP", Title: "WPA/TKIP key descriptor", Sev: SevMed,
			Desc:  "EAPOL-Key descriptor version 1 (HMAC-MD5 / RC4) means WPA-TKIP, deprecated and vulnerable (Michael MIC, Beck-Tews).",
			Mitre: []string{"T1557"}, Rec: "Disable TKIP; require CCMP (AES)."})
	}
	if vers[0] {
		r.add(Finding{ID: "EAPOL-AKM-DEFINED", Title: "AKM-defined key descriptor (WPA3 / OWE / FT-SAE)", Sev: SevInfo,
			Desc: "Descriptor version 0 is used by modern AKMs such as SAE and OWE."})
	}
}

func analyze(src string, demo bool, filter string) *Report {
	r := newReport(src)
	var frames []CapFrame
	var err error
	if demo {
		r.Source = "[synthetic capture: PSK network with PMKID, failed client, wired 802.1X with LEAP]"
		frames, _, err = decodeCapture(demoCapture())
	} else {
		frames, _, err = loadCapture(src)
	}
	if err != nil {
		r.note("load error: " + err.Error())
		r.grade()
		return r
	}
	analyzeFrames(r, frames, filter)
	r.grade()
	return r
}
