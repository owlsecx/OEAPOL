package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// rsnAKMName names an RSN AKM suite selector (00-0F-AC:n).
func rsnAKMName(sel uint32) string {
	switch sel & 0xFF {
	case 1:
		return "802.1X"
	case 2:
		return "PSK"
	case 3:
		return "FT-802.1X"
	case 4:
		return "FT-PSK"
	case 5:
		return "802.1X-SHA256"
	case 6:
		return "PSK-SHA256"
	case 8:
		return "SAE (WPA3)"
	case 9:
		return "FT-SAE"
	case 11:
		return "802.1X-Suite-B"
	case 12:
		return "802.1X-Suite-B-192"
	case 18:
		return "OWE"
	}
	return fmt.Sprintf("akm-%d", sel&0xFF)
}

// EAPOL packet types (IEEE 802.1X-2010).
var eapolType = map[int]string{
	0: "EAP-Packet",
	1: "EAPOL-Start",
	2: "EAPOL-Logoff",
	3: "EAPOL-Key",
	4: "EAPOL-Encapsulated-ASF-Alert",
	5: "EAPOL-MKA",
	6: "EAPOL-Announcement (Generic)",
	7: "EAPOL-Announcement (Specific)",
	8: "EAPOL-Announcement-Req",
}

// EAP codes (RFC 3748).
var eapCode = map[int]string{1: "Request", 2: "Response", 3: "Success", 4: "Failure", 5: "Initiate", 6: "Finish"}

// EAP method types (IANA EAP registry subset).
type eapMethod struct {
	Name string
	Weak bool
	Note string
}

var eapTypes = map[int]eapMethod{
	1:  {"Identity", false, "username disclosed in cleartext"},
	2:  {"Notification", false, ""},
	3:  {"Legacy NAK", false, "method negotiation"},
	4:  {"MD5-Challenge", true, "offline dictionary attack; no mutual auth, no key material"},
	5:  {"OTP", false, "one-time password"},
	6:  {"GTC", true, "cleartext token inside tunnel; risky if tunnel not validated"},
	9:  {"RSA Public Key", false, ""},
	13: {"EAP-TLS", false, "mutual cert auth — strong"},
	17: {"LEAP", true, "Cisco LEAP; MS-CHAPv1 based, broken (asleap)"},
	18: {"EAP-SIM", true, "GSM SIM; A3/A8 weaknesses"},
	21: {"EAP-TTLS", false, "tunneled; secure if server cert validated"},
	23: {"EAP-AKA", false, "UMTS AKA"},
	25: {"PEAP", false, "tunneled MSCHAPv2; secure only if server cert validated"},
	26: {"EAP-MSCHAPv2", true, "MSCHAPv2; crackable (chapcrack) if tunnel absent/invalid"},
	29: {"EAP-MSCHAPv2 (legacy)", true, "legacy"},
	43: {"EAP-FAST", false, "PAC-based; anonymous provisioning risky"},
	47: {"EAP-PSK", false, ""},
	50: {"EAP-AKA'", false, "improved AKA"},
	52: {"EAP-PWD", false, "password-authenticated; dragonfly"},
	53: {"EAP-EKE", false, ""},
	54: {"EAP-PT", false, ""},
	55: {"TEAP", false, "tunnel EAP"},
}

// eapolPkt is one validated EAPOL PDU with its link-layer addressing.
type eapolPkt struct {
	Index   int
	Time    time.Time
	Src     string // transmitter MAC
	Dst     string // receiver MAC
	BSSID   string // 802.11 BSSID ("" on wired captures)
	Via     string // ethernet | 802.11 | sll | raw
	Payload []byte // starts at the EAPOL version byte
}

// EapolFrame is a fully decoded EAPOL PDU.
type EapolFrame struct {
	Index   int
	Src     string
	Dst     string
	BSSID   string
	Version int
	Type    int
	TypeStr string
	Length  int
	// EAP (type 0)
	EapCode  int
	EapID    int
	EapType  int
	EapMeth  string
	Identity string
	// EAPOL-Key (type 3)
	KeyDescType int
	KeyInfo     uint16
	KeyMIC      bool
	KeyACK      bool
	KeyInstall  bool
	KeyPairwise bool
	KeySecure   bool
	KeyEncr     bool
	KeyError    bool
	KeyVer      int
	ReplayCtr   uint64
	Nonce       []byte
	NonceZero   bool
	MICLen      int
	KeyData     []byte
	PMKID       []byte
	HandshakeM  int // 1..4, 0 = group key / unknown
}

// isEapol validates an EAPOL header so arbitrary bytes are never mistaken
// for EAPOL (the old parser decoded every packet in a capture as EAPOL).
func isEapol(b []byte) bool {
	if len(b) < 4 || b[0] < 1 || b[0] > 3 || b[1] > 8 {
		return false
	}
	l := int(binary.BigEndian.Uint16(b[2:4]))
	return l <= len(b)-4 && (b[1] != 3 || l >= 77)
}

func macOf(b []byte) string {
	if len(b) < 6 {
		return ""
	}
	return macStr(b[:6])
}

// dot11HeaderLen computes the MAC header length of a data frame.
func dot11HeaderLen(b []byte) int {
	fc := binary.LittleEndian.Uint16(b)
	n := 24
	if fc&0x0300 == 0x0300 {
		n += 6 // 4-address (WDS / mesh)
	}
	if (fc>>2)&3 == 2 && (fc>>4)&0x8 != 0 {
		n += 2 // QoS control
		if fc&0x8000 != 0 {
			n += 4 // HT control
		}
	}
	return n
}

// extractEapol finds EAPOL PDUs in captured frames of any supported link type.
func extractEapol(frames []CapFrame) []eapolPkt {
	var out []eapolPkt
	for _, f := range frames {
		d := f.Data
		p := eapolPkt{Index: f.Index, Time: time.Unix(int64(f.TsSec), int64(f.TsUsec)*1000)}
		switch f.LinkType {
		case LinkEthernet:
			if len(d) < 14 {
				continue
			}
			et, off := binary.BigEndian.Uint16(d[12:]), 14
			for (et == 0x8100 || et == 0x88a8) && len(d) >= off+4 {
				et, off = binary.BigEndian.Uint16(d[off+2:]), off+4
			}
			if et != 0x888e {
				continue
			}
			p.Dst, p.Src, p.Via, p.Payload = macOf(d[0:]), macOf(d[6:]), "ethernet", d[off:]
		case 113: // Linux cooked
			if len(d) < 16 || binary.BigEndian.Uint16(d[14:]) != 0x888e {
				continue
			}
			p.Src, p.Via, p.Payload = macOf(d[6:]), "sll", d[16:]
		case Link80211, Link80211Radio, LinkPPI:
			if f.LinkType == Link80211Radio {
				d = stripRadiotap(f)
			} else if f.LinkType == LinkPPI && len(d) >= 4 {
				if l := int(binary.LittleEndian.Uint16(d[2:4])); l > 0 && l <= len(d) {
					d = d[l:]
				}
			}
			if len(d) < 24 {
				continue
			}
			fc := binary.LittleEndian.Uint16(d)
			if (fc>>2)&3 != 2 || fc&0x4000 != 0 || (fc>>4)&0x4 != 0 { // data, unprotected, carries payload
				continue
			}
			hl := dot11HeaderLen(d)
			if len(d) < hl+8 || !bytes.Equal(d[hl:hl+8], []byte{0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e}) {
				continue
			}
			a1, a2, a3 := macOf(d[4:]), macOf(d[10:]), macOf(d[16:])
			switch fc & 0x0300 {
			case 0x0100: // to DS: STA → AP
				p.BSSID, p.Src, p.Dst = a1, a2, a3
			case 0x0200: // from DS: AP → STA
				p.BSSID, p.Src, p.Dst = a2, a3, a1
			default:
				p.BSSID, p.Src, p.Dst = a3, a2, a1
			}
			p.Via, p.Payload = "802.11", d[hl+8:]
		case LinkHexEapol: // hex / raw input — try as-is, then behind LLC/SNAP or Ethernet
			switch {
			case len(d) >= 8 && bytes.Equal(d[:8], []byte{0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e}):
				d = d[8:]
			case len(d) >= 14 && d[12] == 0x88 && d[13] == 0x8e:
				p.Dst, p.Src, d = macOf(d[0:]), macOf(d[6:]), d[14:]
			}
			p.Via, p.Payload = "raw", d
		default:
			continue // other link types cannot carry EAPOL
		}
		if isEapol(p.Payload) {
			p.Payload = p.Payload[:4+int(binary.BigEndian.Uint16(p.Payload[2:4]))]
			out = append(out, p)
		}
	}
	return out
}

// parseEapol decodes a validated EAPOL PDU.
func parseEapol(p eapolPkt) EapolFrame {
	b := p.Payload
	f := EapolFrame{Index: p.Index, Src: p.Src, Dst: p.Dst, BSSID: p.BSSID, Version: int(b[0]), Type: int(b[1]),
		Length: int(binary.BigEndian.Uint16(b[2:4]))}
	f.TypeStr = eapolType[f.Type]
	if f.TypeStr == "" {
		f.TypeStr = fmt.Sprintf("Type-%d", f.Type)
	}
	body := b[4:]
	switch f.Type {
	case 0:
		if len(body) >= 4 {
			f.EapCode, f.EapID = int(body[0]), int(body[1])
			el := int(binary.BigEndian.Uint16(body[2:4]))
			if el > len(body) {
				el = len(body)
			}
			if (f.EapCode == 1 || f.EapCode == 2) && el >= 5 {
				f.EapType = int(body[4])
				if m, ok := eapTypes[f.EapType]; ok {
					f.EapMeth = m.Name
				} else {
					f.EapMeth = fmt.Sprintf("EAP-Type-%d", f.EapType)
				}
				if f.EapType == 1 && f.EapCode == 2 && el > 5 {
					f.Identity = strings.Map(func(r rune) rune {
						if r < 0x20 || r > 0x7e {
							return '.'
						}
						return r
					}, string(body[5:el]))
				}
			}
		}
	case 3:
		if len(body) < 77 {
			break
		}
		f.KeyDescType = int(body[0])
		f.KeyInfo = binary.BigEndian.Uint16(body[1:3])
		f.KeyVer = int(f.KeyInfo & 0x07)
		f.KeyPairwise = f.KeyInfo&0x0008 != 0
		f.KeyInstall = f.KeyInfo&0x0040 != 0
		f.KeyACK = f.KeyInfo&0x0080 != 0
		f.KeyMIC = f.KeyInfo&0x0100 != 0
		f.KeySecure = f.KeyInfo&0x0200 != 0
		f.KeyError = f.KeyInfo&0x0400 != 0
		f.KeyEncr = f.KeyInfo&0x1000 != 0
		f.ReplayCtr = binary.BigEndian.Uint64(body[5:13])
		f.Nonce = body[13:45]
		f.NonceZero = allZero(f.Nonce)
		// MIC is 16 bytes, or 24 for the SHA-384 AKMs; pick the one whose
		// key-data length field matches the remaining bytes.
		for _, ml := range []int{16, 24} {
			at := 77 + ml
			if len(body) >= at+2 {
				dl := int(binary.BigEndian.Uint16(body[at:]))
				if at+2+dl == len(body) {
					f.MICLen, f.KeyData = ml, body[at+2:]
					break
				}
			}
		}
		if f.MICLen == 0 && len(body) >= 95 {
			f.MICLen = 16
			dl := int(binary.BigEndian.Uint16(body[93:]))
			if 95+dl <= len(body) {
				f.KeyData = body[95 : 95+dl]
			}
		}
		if !f.KeyEncr {
			for i := 0; i+2 <= len(f.KeyData); {
				t, l := f.KeyData[i], int(f.KeyData[i+1])
				if i+2+l > len(f.KeyData) {
					break
				}
				v := f.KeyData[i+2 : i+2+l]
				if t == 0xdd && l >= 20 && bytes.Equal(v[:4], []byte{0x00, 0x0f, 0xac, 0x04}) && !allZero(v[4:20]) {
					f.PMKID = v[4:20]
				}
				i += 2 + l
			}
		}
		f.HandshakeM = classifyHandshake(f)
	}
	return f
}

// classifyHandshake maps Key Information bits (plus the nonce) to M1..M4.
// M2 and M4 share their flags on many stacks; M4 carries an all-zero nonce.
func classifyHandshake(f EapolFrame) int {
	if !f.KeyPairwise {
		return 0 // group-key handshake
	}
	switch {
	case f.KeyACK && !f.KeyMIC:
		return 1
	case f.KeyACK && f.KeyMIC && f.KeyInstall:
		return 3
	case !f.KeyACK && f.KeyMIC && (f.KeySecure || f.NonceZero) && !(len(f.KeyData) > 0 && !f.NonceZero):
		return 4
	case !f.KeyACK && f.KeyMIC:
		return 2
	}
	return 0
}

// bssInfo is what a beacon / probe response says about a network.
type bssInfo struct {
	SSID string
	AKMs []string
}

// beaconAKMs reads SSID and RSN AKM suites from beacons / probe responses.
func beaconAKMs(frames []CapFrame) map[string]bssInfo {
	out := map[string]bssInfo{}
	for _, f := range frames {
		if f.LinkType != Link80211 && f.LinkType != Link80211Radio && f.LinkType != LinkPPI {
			continue
		}
		d := f.Data
		if f.LinkType == Link80211Radio {
			d = stripRadiotap(f)
		} else if f.LinkType == LinkPPI && len(d) >= 4 {
			if l := int(binary.LittleEndian.Uint16(d[2:4])); l > 0 && l <= len(d) {
				d = d[l:]
			}
		}
		if len(d) < 36 {
			continue
		}
		fc := binary.LittleEndian.Uint16(d)
		if (fc>>2)&3 != 0 || ((fc>>4)&0xf != 8 && (fc>>4)&0xf != 5) {
			continue
		}
		bssid := macOf(d[16:])
		info := bssInfo{}
		for i := 36; i+2 <= len(d); {
			id, l := d[i], int(d[i+1])
			if i+2+l > len(d) {
				break
			}
			v := d[i+2 : i+2+l]
			switch id {
			case 0:
				info.SSID = string(v)
			case 48: // RSN: ver(2) group(4) npair(2) pair(4n) nakm(2) akm(4n)
				if len(v) >= 8 {
					np := int(binary.LittleEndian.Uint16(v[6:]))
					o := 8 + 4*np
					if len(v) >= o+2 {
						na := int(binary.LittleEndian.Uint16(v[o:]))
						for k := 0; k < na && len(v) >= o+2+4*(k+1); k++ {
							s := v[o+2+4*k : o+6+4*k]
							info.AKMs = append(info.AKMs, rsnAKMName(uint32(s[3])))
						}
					}
				}
			}
			i += 2 + l
		}
		if old, ok := out[bssid]; !ok || len(old.AKMs) == 0 {
			out[bssid] = info
		}
	}
	return out
}

// session is one authenticator ↔ supplicant exchange.
type session struct {
	AP, STA  string
	Frames   []EapolFrame
	M        [5]int
	PMKID    []byte
	KeyVers  map[int]bool
	EapFail  int
	EapOK    int
	Methods  map[int]bool
	Pairs    []string // crackable message pairs, e.g. "M1+M2 (rc 1)"
	M3Resend int
}

func sessionKey(f EapolFrame) (string, string) {
	// The authenticator sends EAP-Requests and Key frames with ACK set.
	switch {
	case f.Type == 3 && f.KeyACK, f.Type == 0 && (f.EapCode == 1 || f.EapCode == 3 || f.EapCode == 4):
		return f.Src, f.Dst
	case f.Type == 1: // EAPOL-Start comes from the supplicant
		return f.Dst, f.Src
	}
	return f.Dst, f.Src
}

func buildSessions(frames []EapolFrame) []*session {
	m := map[string]*session{}
	var order []string
	for _, f := range frames {
		if f.Type == 1 || f.Type == 2 {
			continue // EAPOL-Start / Logoff go to the PAE group address, not a peer
		}
		ap, sta := sessionKey(f)
		if f.BSSID != "" {
			ap = f.BSSID
		}
		k := ap + "|" + sta
		s := m[k]
		if s == nil {
			s = &session{AP: ap, STA: sta, KeyVers: map[int]bool{}, Methods: map[int]bool{}}
			m[k] = s
			order = append(order, k)
		}
		s.Frames = append(s.Frames, f)
		switch f.Type {
		case 3:
			if f.HandshakeM > 0 {
				s.M[f.HandshakeM]++
			}
			s.KeyVers[f.KeyVer] = true
			if f.PMKID != nil && s.PMKID == nil {
				s.PMKID = f.PMKID
			}
		case 0:
			switch f.EapCode {
			case 3:
				s.EapOK++
			case 4:
				s.EapFail++
			case 1, 2:
				s.Methods[f.EapType] = true
			}
		}
	}
	var out []*session
	for _, k := range order {
		s := m[k]
		// crackable pairs: M1/M2 share a replay counter; M3 = M2's counter + 1
		var m1, m2, m3 []EapolFrame
		for _, f := range s.Frames {
			switch f.HandshakeM {
			case 1:
				m1 = append(m1, f)
			case 2:
				m2 = append(m2, f)
			case 3:
				m3 = append(m3, f)
			}
		}
		seen := map[string]bool{}
		for _, b := range m2 {
			for _, a := range m1 {
				if a.ReplayCtr == b.ReplayCtr && !seen["12"] {
					s.Pairs, seen["12"] = append(s.Pairs, fmt.Sprintf("M1+M2 (replay %d)", a.ReplayCtr)), true
				}
			}
			for _, c := range m3 {
				if c.ReplayCtr == b.ReplayCtr+1 && !seen["23"] {
					s.Pairs, seen["23"] = append(s.Pairs, fmt.Sprintf("M2+M3 (replay %d)", c.ReplayCtr)), true
				}
			}
		}
		anon := map[string]int{}
		for _, c := range m3 {
			anon[string(c.Nonce)]++
		}
		for _, n := range anon {
			if n > 1 {
				s.M3Resend += n - 1
			}
		}
		out = append(out, s)
	}
	return out
}

// akmClass summarises a network's AKMs: "psk", "sae", "8021x", "owe" or "".
func akmClass(akms []string) string {
	has := func(p string) bool {
		for _, a := range akms {
			if strings.Contains(a, p) {
				return true
			}
		}
		return false
	}
	switch {
	case has("PSK") && !has("SAE"):
		return "psk"
	case has("PSK") && has("SAE"):
		return "psk+sae" // WPA2/WPA3 transition: PSK clients stay crackable
	case has("SAE"):
		return "sae"
	case has("OWE"):
		return "owe"
	case has("802.1X"):
		return "8021x"
	}
	return ""
}
