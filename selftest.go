package main

import (
	"encoding/binary"
	"fmt"
	"strconv"
)

// ---- synthetic demo capture (built as real bytes, parsed by the real pipeline) ----

func eapolKeyPDU(info uint16, replay uint64, nonce byte, keyData []byte) []byte {
	body := make([]byte, 95)
	body[0] = 2
	binary.BigEndian.PutUint16(body[1:], info)
	binary.BigEndian.PutUint16(body[3:], 16)
	binary.BigEndian.PutUint64(body[5:], replay)
	if nonce != 0 {
		for i := 13; i < 45; i++ {
			body[i] = nonce + byte(i)
		}
	}
	if info&0x0100 != 0 {
		for i := 77; i < 93; i++ {
			body[i] = 0x5a
		}
	}
	binary.BigEndian.PutUint16(body[93:], uint16(len(keyData)))
	body = append(body, keyData...)
	return append([]byte{2, 3, byte(len(body) >> 8), byte(len(body))}, body...)
}

func dot11Data(fromAP bool, ap, sta []byte, qos bool, pdu []byte) []byte {
	fc := []byte{0x08, 0x01} // data, to DS
	a1, a2, a3 := ap, sta, ap
	if fromAP {
		fc[1], a1, a2, a3 = 0x02, sta, ap, ap
	}
	if qos {
		fc[0] = 0x88
	}
	h := append(append(append(append(fc, 0, 0), a1...), a2...), a3...)
	h = append(h, 0, 0)
	if qos {
		h = append(h, 0, 0)
	}
	h = append(h, 0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e)
	return append(h, pdu...)
}

func demoCapture() []byte {
	ap := []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	sta := []byte{0x3c, 0x07, 0x54, 0x01, 0x02, 0x03}
	bad := []byte{0x9a, 0xbb, 0xcc, 0x00, 0x00, 0x07}
	rt := []byte{0, 0, 8, 0, 0, 0, 0, 0}
	var pk [][]byte
	// beacon: SSID OwlLab-PSK, RSN with PSK AKM
	bcn := []byte{0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	bcn = append(append(append(bcn, ap...), ap...), 0, 0)
	bcn = append(bcn, make([]byte, 8)...)
	bcn = append(bcn, 0x64, 0, 0x11, 0x04)
	bcn = append(bcn, 0, 10)
	bcn = append(bcn, "OwlLab-PSK"...)
	bcn = append(bcn, 48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0)
	pk = append(pk, append(rt, bcn...))
	// good client: M1 (with PMKID KDE), M2 (RSN IE), M3, M3 resend, M4
	pmkidKDE := append([]byte{0xdd, 20, 0x00, 0x0f, 0xac, 0x04}, []byte("PMKIDPMKIDPMKID!")...)
	rsnIE := []byte{48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0}
	pk = append(pk, append(rt, dot11Data(true, ap, sta, false, eapolKeyPDU(0x008a, 1, 0x10, pmkidKDE))...))
	pk = append(pk, append(rt, dot11Data(false, ap, sta, true, eapolKeyPDU(0x010a, 1, 0x40, rsnIE))...))
	m3 := eapolKeyPDU(0x13ca, 2, 0x10, make([]byte, 56))
	pk = append(pk, append(rt, dot11Data(true, ap, sta, false, m3)...))
	pk = append(pk, append(rt, dot11Data(true, ap, sta, false, eapolKeyPDU(0x13ca, 3, 0x10, make([]byte, 56)))...))
	pk = append(pk, append(rt, dot11Data(false, ap, sta, true, eapolKeyPDU(0x030a, 3, 0, nil))...))
	// second client keeps failing: M1/M2 ×4, never an M3
	for i := uint64(0); i < 4; i++ {
		pk = append(pk, append(rt, dot11Data(true, ap, bad, false, eapolKeyPDU(0x008a, 10+i, 0x20, nil))...))
		pk = append(pk, append(rt, dot11Data(false, ap, bad, false, eapolKeyPDU(0x010a, 10+i, 0x60, rsnIE))...))
	}
	// an encrypted data frame and a non-EAPOL frame that must be ignored
	pk = append(pk, append(rt, append([]byte{0x08, 0x42}, make([]byte, 40)...)...))
	pk = append(pk, append(rt, dot11Data(false, ap, sta, false, []byte{0x45, 0, 0, 20})...))
	// wired 802.1X exchange on a switch port (Ethernet link type)
	sw := []byte{0x00, 0x1b, 0x54, 0xaa, 0xbb, 0x01}
	pc := []byte{0x00, 0x50, 0x56, 0x12, 0x34, 0x56}
	eth := func(src, dst []byte, pdu []byte) []byte {
		return append(append(append(append([]byte{}, dst...), src...), 0x88, 0x8e), pdu...)
	}
	eap := func(code, id, typ byte, data []byte) []byte {
		l := 5 + len(data)
		p := append([]byte{code, id, byte(l >> 8), byte(l), typ}, data...)
		return append([]byte{2, 0, byte(l >> 8), byte(l)}, p...)
	}
	var wired [][]byte
	wired = append(wired, eth(pc, []byte{0x01, 0x80, 0xc2, 0, 0, 3}, []byte{2, 1, 0, 0}))
	wired = append(wired, eth(sw, pc, eap(1, 1, 1, nil)))
	wired = append(wired, eth(pc, sw, eap(2, 1, 1, []byte("alice@corp.example"))))
	wired = append(wired, eth(sw, pc, eap(1, 2, 17, []byte{1, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8})))
	wired = append(wired, eth(pc, sw, eap(2, 2, 17, make([]byte, 27))))
	wired = append(wired, eth(sw, pc, []byte{2, 0, 0, 4, 3, 2, 0, 4}))
	return mergeCaptures(capWriter(127, pk, 1730275200), capWriter(1, wired, 1730275300))
}

// capWriter builds a classic pcap with one link type.
func capWriter(link uint32, pkts [][]byte, ts uint32) []byte {
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h, 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], 65535)
	binary.LittleEndian.PutUint32(h[20:], link)
	for i, p := range pkts {
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec, ts+uint32(i))
		binary.LittleEndian.PutUint32(rec[8:], uint32(len(p)))
		binary.LittleEndian.PutUint32(rec[12:], uint32(len(p)))
		h = append(append(h, rec...), p...)
	}
	return h
}

// mergeCaptures combines two single-link pcaps into a pcapng with one
// interface per input, so a single demo exercises 802.11 and Ethernet.
func mergeCaptures(caps ...[]byte) []byte {
	le := binary.LittleEndian
	block := func(typ uint32, body []byte) []byte {
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
		n := uint32(12 + len(body))
		b := make([]byte, 8)
		le.PutUint32(b, typ)
		le.PutUint32(b[4:], n)
		b = append(b, body...)
		t := make([]byte, 4)
		le.PutUint32(t, n)
		return append(b, t...)
	}
	shb := make([]byte, 16)
	le.PutUint32(shb, 0x1a2b3c4d)
	le.PutUint16(shb[4:], 1)
	for i := 8; i < 16; i++ {
		shb[i] = 0xff
	}
	out := block(0x0a0d0d0a, shb)
	for i, c := range caps {
		fr, link, err := parsePcap(c)
		if err != nil {
			continue
		}
		idb := make([]byte, 8)
		le.PutUint16(idb, uint16(link))
		le.PutUint32(idb[4:], 65535)
		out = append(out, block(1, idb)...)
		for _, f := range fr {
			epb := make([]byte, 20)
			le.PutUint32(epb, uint32(i))
			us := uint64(f.TsSec)*1e6 + uint64(f.TsUsec)
			le.PutUint32(epb[4:], uint32(us>>32))
			le.PutUint32(epb[8:], uint32(us))
			le.PutUint32(epb[12:], uint32(len(f.Data)))
			le.PutUint32(epb[16:], uint32(len(f.Data)))
			out = append(out, block(6, append(epb, f.Data...))...)
		}
	}
	return out
}

// ---------- self-test ----------

func runSelfTest() bool {
	banner()
	pass, fail := 0, 0
	check := func(n string, ok bool, got string) {
		if ok {
			okMsg(n)
			pass++
		} else {
			errMsg(n + "  →  " + got)
			fail++
		}
	}
	frames, _, err := decodeCapture(demoCapture())
	check("pcapng with two link types decoded", err == nil && len(frames) == 22, fmt.Sprint(err, len(frames)))
	links := map[uint32]int{}
	for _, f := range frames {
		links[f.LinkType]++
	}
	check("per-interface link types kept (radiotap + Ethernet)", links[127] == 16 && links[1] == 6, fmt.Sprint(links))
	pk := extractEapol(frames)
	check("only real EAPOL extracted (beacon / encrypted / IP ignored)", len(pk) == 19, strconv.Itoa(len(pk)))
	var fr []EapolFrame
	for _, p := range pk {
		fr = append(fr, parseEapol(p))
	}
	ms := ""
	for _, f := range fr[:5] {
		ms += strconv.Itoa(f.HandshakeM)
	}
	check("M1 M2 M3 M3 M4 classified (QoS header, zero-nonce M4)", ms == "12334", ms)
	check("PMKID KDE extracted from M1", fr[0].PMKID != nil && string(fr[0].PMKID) == "PMKIDPMKIDPMKID!", "")
	check("EAP identity extracted", func() bool {
		for _, f := range fr {
			if f.Identity == "alice@corp.example" {
				return true
			}
		}
		return false
	}(), "")
	nets := beaconAKMs(frames)
	check("beacon RSN → PSK network", akmClass(nets["02:11:22:33:44:55"].AKMs) == "psk" && nets["02:11:22:33:44:55"].SSID == "OwlLab-PSK", fmt.Sprint(nets))
	r := analyze("", true, "")
	ids := map[string]string{}
	for _, f := range r.Findings {
		ids[f.ID] = f.Sev
	}
	check("findings: handshake, PMKID, failed auth, LEAP, identity, M3 resend", ids["EAPOL-HANDSHAKE"] != "" && ids["EAPOL-PMKID"] != "" && ids["EAPOL-FAILED-AUTH"] != "" && ids["EAPOL-WEAK-EAP-17"] == SevCrit && ids["EAPOL-IDENTITY"] != "" && ids["EAPOL-M3-RETRANSMIT"] != "", fmt.Sprint(ids))
	// a WPA3-SAE network: handshake is not offline-crackable
	sess := buildSessions(fr[:5])
	cls := akmClass([]string{"SAE (WPA3)"})
	check("SAE network classified as not PSK", cls == "sae" && len(sess) == 1 && len(sess[0].Pairs) == 2, fmt.Sprint(cls, sess[0].Pairs))
	// random bytes must never be accepted as EAPOL
	junk := []CapFrame{{Data: []byte{0x45, 0x00, 0x00, 0x1c, 1, 2, 3, 4, 5, 6, 7, 8}, LinkType: LinkHexEapol}, {Data: []byte("hello world, not eapol"), LinkType: LinkHexEapol},
		{Data: []byte{2, 3, 0, 0, 9, 9, 9, 9}, LinkType: LinkRaw}} // raw-IP link type never carries EAPOL
	check("non-EAPOL raw input rejected", len(extractEapol(junk)) == 0, "")
	// nanosecond pcap magic
	ns := capWriter(1, nil, 0)
	binary.LittleEndian.PutUint32(ns, 0xa1b23c4d)
	_, _, err = decodeCapture(ns)
	check("nanosecond pcap accepted", err == nil, fmt.Sprint(err))
	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("all %d self-tests passed", pass))
	} else {
		errMsg(fmt.Sprintf("%d passed, %d failed", pass, fail))
	}
	return fail == 0
}
