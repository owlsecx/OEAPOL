package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"strings"
)

// ============================ INPUT LOADERS ============================

// CapFrame is one captured frame with metadata.
type CapFrame struct {
	Index    int
	TsSec    uint32
	TsUsec   uint32
	Data     []byte
	OrigLen  uint32
	LinkType uint32
}

const (
	LinkEthernet   = 1
	LinkRaw        = 101
	Link80211      = 105
	Link80211Radio = 127 // radiotap
	LinkPPI        = 192
	LinkBLE        = 251
	Link802154     = 195
	LinkHexEapol   = 0xfffe0001 // internal: hex text / unrecognised file treated as raw EAPOL
)

// loadBytes reads a file (or returns error).
func loadBytes(path string) ([]byte, error) {
	return os.ReadFile(strings.TrimSpace(path))
}

// looksHex reports whether a blob is a hex/whitespace text dump.
func looksHex(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	n := 0
	for _, c := range b {
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
		case c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == ':' || c == ',':
		case c == 'x' || c == 'X':
		default:
			return false
		}
		n++
		if n > 4096 {
			break
		}
	}
	return true
}

// parseHexDump converts a hex text blob into raw bytes.
func parseHexDump(b []byte) []byte {
	s := string(b)
	s = strings.ReplaceAll(s, "0x", "")
	s = strings.ReplaceAll(s, "0X", "")
	var sb strings.Builder
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
			sb.WriteRune(c)
		}
	}
	h := sb.String()
	if len(h)%2 == 1 {
		h = h[:len(h)-1]
	}
	out, _ := hex.DecodeString(h)
	return out
}

// parsePcap parses classic libpcap files (both endiannesses).
func parsePcap(b []byte) ([]CapFrame, uint32, error) {
	if len(b) < 24 {
		return nil, 0, errors.New("pcap: too short")
	}
	magic := binary.BigEndian.Uint32(b[0:4])
	var bo binary.ByteOrder
	switch magic {
	case 0xa1b2c3d4, 0xa1b2cd34, 0xa1b23c4d:
		bo = binary.BigEndian
	case 0xd4c3b2a1, 0x34cdb2a1, 0x4d3cb2a1:
		bo = binary.LittleEndian
	default:
		return nil, 0, errors.New("pcap: bad magic")
	}
	linkType := bo.Uint32(b[20:24]) & 0xffff
	nano := magic == 0xa1b23c4d || magic == 0x4d3cb2a1
	var frames []CapFrame
	off := 24
	idx := 0
	for off+16 <= len(b) {
		tsSec := bo.Uint32(b[off : off+4])
		tsUsec := bo.Uint32(b[off+4 : off+8])
		inclLen := bo.Uint32(b[off+8 : off+12])
		origLen := bo.Uint32(b[off+12 : off+16])
		off += 16
		if off+int(inclLen) > len(b) || inclLen > 1<<24 {
			break
		}
		data := make([]byte, inclLen)
		copy(data, b[off:off+int(inclLen)])
		off += int(inclLen)
		if nano {
			tsUsec /= 1000
		}
		frames = append(frames, CapFrame{Index: idx, TsSec: tsSec, TsUsec: tsUsec, Data: data, OrigLen: origLen, LinkType: linkType})
		idx++
	}
	return frames, linkType, nil
}

// parsePcapNG parses a minimal subset of the pcapng format (SHB/IDB/EPB/SPB).
func parsePcapNG(b []byte) ([]CapFrame, uint32, error) {
	if len(b) < 12 || binary.LittleEndian.Uint32(b[0:4]) != 0x0A0D0D0A {
		return nil, 0, errors.New("pcapng: not a section header")
	}
	bo := binary.ByteOrder(binary.LittleEndian)
	if binary.LittleEndian.Uint32(b[8:12]) != 0x1A2B3C4D {
		if binary.BigEndian.Uint32(b[8:12]) == 0x1A2B3C4D {
			bo = binary.BigEndian
		}
	}
	var frames []CapFrame
	var linkType uint32
	var links []uint32 // one link type per interface (IDB), in order
	off := 0
	idx := 0
	for off+12 <= len(b) {
		bt := bo.Uint32(b[off : off+4])
		if bt == 0x0A0D0D0A && off+12 <= len(b) { // new section: byte order and interfaces reset
			if binary.LittleEndian.Uint32(b[off+8:]) == 0x1A2B3C4D {
				bo = binary.LittleEndian
			} else {
				bo = binary.BigEndian
			}
			links = nil
		}
		blen := bo.Uint32(b[off+4 : off+8])
		if blen < 12 || off+int(blen) > len(b) {
			break
		}
		body := b[off+8 : off+int(blen)-4]
		switch bt {
		case 0x00000001: // IDB
			if len(body) >= 2 {
				linkType = uint32(bo.Uint16(body[0:2]))
				links = append(links, linkType)
			}
		case 0x00000006: // EPB
			if len(body) >= 20 {
				capLen := bo.Uint32(body[12:16])
				lt := linkType
				if iface := int(bo.Uint32(body[0:4])); iface < len(links) {
					lt = links[iface]
				}
				us := uint64(bo.Uint32(body[4:8]))<<32 | uint64(bo.Uint32(body[8:12])) // default µs resolution
				if 20+int(capLen) <= len(body) {
					d := make([]byte, capLen)
					copy(d, body[20:20+int(capLen)])
					frames = append(frames, CapFrame{Index: idx, TsSec: uint32(us / 1e6), TsUsec: uint32(us % 1e6), Data: d, OrigLen: capLen, LinkType: lt})
					idx++
				}
			}
		case 0x00000003: // SPB
			if len(body) >= 4 {
				d := make([]byte, len(body)-4)
				copy(d, body[4:])
				frames = append(frames, CapFrame{Index: idx, Data: d, OrigLen: uint32(len(d)), LinkType: linkType})
				idx++
			}
		}
		off += int(blen)
	}
	return frames, linkType, nil
}

// loadCapture resolves pcap/pcapng/hex automatically.
func loadCapture(path string) ([]CapFrame, uint32, error) {
	b, err := loadBytes(path)
	if err != nil {
		return nil, 0, err
	}
	return decodeCapture(b)
}

func decodeCapture(b []byte) ([]CapFrame, uint32, error) {
	if len(b) >= 4 {
		m := binary.BigEndian.Uint32(b[0:4])
		if m == 0xa1b2c3d4 || m == 0xd4c3b2a1 || m == 0xa1b2cd34 || m == 0x34cdb2a1 || m == 0xa1b23c4d || m == 0x4d3cb2a1 {
			return parsePcap(b)
		}
		if binary.LittleEndian.Uint32(b[0:4]) == 0x0A0D0D0A {
			return parsePcapNG(b)
		}
	}
	if looksHex(b) {
		raw := parseHexDump(b)
		if len(raw) > 0 {
			return []CapFrame{{Index: 0, Data: raw, OrigLen: uint32(len(raw)), LinkType: LinkHexEapol}}, LinkHexEapol, nil
		}
	}
	return []CapFrame{{Index: 0, Data: b, OrigLen: uint32(len(b)), LinkType: LinkHexEapol}}, LinkHexEapol, nil
}

// stripRadiotap removes a radiotap header if present, returning the 802.11 body.
func stripRadiotap(f CapFrame) []byte {
	if f.LinkType != Link80211Radio {
		return f.Data
	}
	if len(f.Data) < 4 {
		return f.Data
	}
	l := int(binary.LittleEndian.Uint16(f.Data[2:4]))
	if l <= 0 || l > len(f.Data) {
		return f.Data
	}
	return f.Data[l:]
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
