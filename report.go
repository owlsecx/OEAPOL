package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ============================ DATA MODEL ============================

// Severity levels, ordered.
const (
	SevInfo = "INFO"
	SevLow  = "LOW"
	SevMed  = "MEDIUM"
	SevHigh = "HIGH"
	SevCrit = "CRITICAL"
)

// Finding is a single analysis result with MITRE ATT&CK mapping.
type Finding struct {
	ID    string   `json:"id"`
	Title string   `json:"title"`
	Sev   string   `json:"severity"`
	Desc  string   `json:"description"`
	Loc   string   `json:"location"`
	Mitre []string `json:"mitre"`
	Rec   string   `json:"recommendation"`
	Score int      `json:"score"`
}

// Table is a named grid of rows for structured output.
type Table struct {
	Title   string     `json:"title"`
	Headers []string   `json:"headers"`
	Rows    [][]string `json:"rows"`
}

// KV is an ordered key/value pair for summary stats.
type KV struct {
	K string `json:"key"`
	V string `json:"value"`
}

// Report is the unified analysis output every tool produces.
type Report struct {
	Tool      string    `json:"tool"`
	Version   string    `json:"version"`
	Category  string    `json:"category"`
	Generated string    `json:"generated"`
	Source    string    `json:"source"`
	Grade     string    `json:"grade"`
	Score     int       `json:"score"`
	Stats     []KV      `json:"stats"`
	Tables    []Table   `json:"tables"`
	Findings  []Finding `json:"findings"`
	Notes     []string  `json:"notes"`
}

func sevRank(s string) int {
	switch s {
	case SevCrit:
		return 4
	case SevHigh:
		return 3
	case SevMed:
		return 2
	case SevLow:
		return 1
	default:
		return 0
	}
}

func sevColor(s string) string {
	switch s {
	case SevCrit:
		return MAG + B
	case SevHigh:
		return R + B
	case SevMed:
		return YLW
	case SevLow:
		return CYN
	default:
		return GY
	}
}

// addFinding appends a finding with a stable auto id when none given.
func (r *Report) add(f Finding) {
	if f.ID == "" {
		f.ID = fmt.Sprintf("%s-%03d", shortTool(), len(r.Findings)+1)
	}
	if f.Score == 0 {
		f.Score = sevRank(f.Sev) * 20
	}
	r.Findings = append(r.Findings, f)
}

func (r *Report) stat(k, v string) { r.Stats = append(r.Stats, KV{k, v}) }

func (r *Report) note(s string) { r.Notes = append(r.Notes, s) }

func (r *Report) addTable(t Table) { r.Tables = append(r.Tables, t) }

func shortTool() string {
	s := APPNAME
	if len(s) <= 6 {
		return strings.ToUpper(s)
	}
	return strings.ToUpper(s[:6])
}

// grade computes an A+..F posture grade from the finding mix.
func (r *Report) grade() {
	total := 0
	worst := 0
	for _, f := range r.Findings {
		total += sevRank(f.Sev)
		if sevRank(f.Sev) > worst {
			worst = sevRank(f.Sev)
		}
	}
	// Penalty model: weighted by severity density and worst-case.
	pen := total*6 + worst*12
	score := 100 - pen
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	r.Score = score
	r.Grade = gradeLetter(score)
}

func gradeLetter(score int) string {
	switch {
	case score >= 97:
		return "A+"
	case score >= 93:
		return "A"
	case score >= 90:
		return "A-"
	case score >= 87:
		return "B+"
	case score >= 83:
		return "B"
	case score >= 80:
		return "B-"
	case score >= 77:
		return "C+"
	case score >= 73:
		return "C"
	case score >= 70:
		return "C-"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

func newReport(src string) *Report {
	return &Report{
		Tool:      APPNAME,
		Version:   VERSION,
		Category:  CATEGORY,
		Generated: time.Now().Format("2006-01-02 15:04:05 -0700"),
		Source:    src,
		Stats:     []KV{},
		Tables:    []Table{},
		Findings:  []Finding{},
		Notes:     []string{},
	}
}

// ============================ EXPORT ENGINE ============================

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if sevRank(fs[i].Sev) != sevRank(fs[j].Sev) {
			return sevRank(fs[i].Sev) > sevRank(fs[j].Sev)
		}
		return fs[i].ID < fs[j].ID
	})
}

func render(r *Report, format string) string {
	sortFindings(r.Findings)
	switch strings.ToLower(format) {
	case "md", "markdown":
		return exportMD(r)
	case "json":
		return exportJSON(r)
	case "csv":
		return exportCSV(r)
	case "sarif":
		return exportSARIF(r)
	default:
		return exportTXT(r)
	}
}

func exportTXT(r *Report) string {
	var sb strings.Builder
	w := func(f string, a ...interface{}) { sb.WriteString(fmt.Sprintf(f, a...)) }
	w("%s\n", strings.Repeat("=", 72))
	w("%s  v%s  [%s]\n", r.Tool, r.Version, r.Category)
	w("%s\n", TAGLINE)
	w("Generated : %s\n", r.Generated)
	w("Source    : %s\n", r.Source)
	w("Grade     : %s  (score %d/100)\n", r.Grade, r.Score)
	w("%s\n", strings.Repeat("=", 72))
	if len(r.Stats) > 0 {
		w("\n-- SUMMARY --\n")
		for _, s := range r.Stats {
			w("  %-28s : %s\n", s.K, s.V)
		}
	}
	for _, t := range r.Tables {
		w("\n-- %s --\n", t.Title)
		w("%s\n", strings.Join(t.Headers, " | "))
		for _, row := range t.Rows {
			w("%s\n", strings.Join(row, " | "))
		}
	}
	if len(r.Findings) > 0 {
		w("\n-- FINDINGS (%d) --\n", len(r.Findings))
		for _, f := range r.Findings {
			w("\n[%s] %s  (%s)\n", f.Sev, f.Title, f.ID)
			if f.Loc != "" {
				w("  location : %s\n", f.Loc)
			}
			w("  detail   : %s\n", f.Desc)
			if len(f.Mitre) > 0 {
				w("  mitre    : %s\n", strings.Join(f.Mitre, ", "))
			}
			if f.Rec != "" {
				w("  fix      : %s\n", f.Rec)
			}
		}
	}
	if len(r.Notes) > 0 {
		w("\n-- NOTES --\n")
		for _, n := range r.Notes {
			w("  * %s\n", n)
		}
	}
	w("\n%s\n", strings.Repeat("=", 72))
	w("Authorized testing only. (c) owlsec.org — khaled.s.haddad\n")
	return sb.String()
}

func exportMD(r *Report) string {
	var sb strings.Builder
	w := func(f string, a ...interface{}) { sb.WriteString(fmt.Sprintf(f, a...)) }
	w("# %s report\n\n", r.Tool)
	w("> %s\n\n", TAGLINE)
	w("| Field | Value |\n|---|---|\n")
	w("| Tool | %s v%s |\n", r.Tool, r.Version)
	w("| Category | %s |\n", r.Category)
	w("| Generated | %s |\n", r.Generated)
	w("| Source | %s |\n", mdEsc(r.Source))
	w("| Grade | **%s** (%d/100) |\n", r.Grade, r.Score)
	if len(r.Stats) > 0 {
		w("\n## Summary\n\n| Metric | Value |\n|---|---|\n")
		for _, s := range r.Stats {
			w("| %s | %s |\n", mdEsc(s.K), mdEsc(s.V))
		}
	}
	for _, t := range r.Tables {
		w("\n## %s\n\n", t.Title)
		w("| %s |\n", strings.Join(t.Headers, " | "))
		w("|%s\n", strings.Repeat("---|", len(t.Headers)))
		for _, row := range t.Rows {
			esc := make([]string, len(row))
			for i, c := range row {
				esc[i] = mdEsc(c)
			}
			w("| %s |\n", strings.Join(esc, " | "))
		}
	}
	if len(r.Findings) > 0 {
		w("\n## Findings\n\n")
		for _, f := range r.Findings {
			w("### [%s] %s `%s`\n\n", f.Sev, f.Title, f.ID)
			if f.Loc != "" {
				w("- **Location**: %s\n", mdEsc(f.Loc))
			}
			w("- **Detail**: %s\n", mdEsc(f.Desc))
			if len(f.Mitre) > 0 {
				w("- **MITRE**: %s\n", strings.Join(f.Mitre, ", "))
			}
			if f.Rec != "" {
				w("- **Fix**: %s\n", mdEsc(f.Rec))
			}
			w("\n")
		}
	}
	if len(r.Notes) > 0 {
		w("\n## Notes\n\n")
		for _, n := range r.Notes {
			w("- %s\n", mdEsc(n))
		}
	}
	return sb.String()
}

func mdEsc(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func exportJSON(r *Report) string {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(b)
}

func exportCSV(r *Report) string {
	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	cw.Write([]string{"type", "id", "severity", "title", "location", "mitre", "detail", "recommendation"})
	for _, f := range r.Findings {
		cw.Write([]string{"finding", f.ID, f.Sev, f.Title, f.Loc, strings.Join(f.Mitre, ";"), f.Desc, f.Rec})
	}
	for _, t := range r.Tables {
		for _, row := range t.Rows {
			rec := []string{"row:" + t.Title}
			rec = append(rec, row...)
			cw.Write(rec)
		}
	}
	cw.Flush()
	return buf.String()
}

// exportSARIF produces SARIF 2.1.0 with findings as results.
func exportSARIF(r *Report) string {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string                 `json:"id"`
		Name             string                 `json:"name"`
		ShortDescription sarifMsg               `json:"shortDescription"`
		FullDescription  sarifMsg               `json:"fullDescription"`
		Properties       map[string]interface{} `json:"properties,omitempty"`
		HelpURI          string                 `json:"helpUri,omitempty"`
	}
	type sarifLoc struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
		} `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID     string                 `json:"ruleId"`
		Level      string                 `json:"level"`
		Message    sarifMsg               `json:"message"`
		Locations  []sarifLoc             `json:"locations,omitempty"`
		Properties map[string]interface{} `json:"properties,omitempty"`
	}
	level := func(s string) string {
		switch s {
		case SevCrit, SevHigh:
			return "error"
		case SevMed:
			return "warning"
		case SevLow:
			return "note"
		default:
			return "none"
		}
	}
	ruleSet := map[string]sarifRule{}
	var rules []sarifRule
	var results []sarifResult
	for _, f := range r.Findings {
		if _, ok := ruleSet[f.ID]; !ok {
			rule := sarifRule{
				ID:               f.ID,
				Name:             strings.ReplaceAll(f.Title, " ", ""),
				ShortDescription: sarifMsg{Text: f.Title},
				FullDescription:  sarifMsg{Text: f.Desc},
				HelpURI:          "https://owlsec.org",
				Properties:       map[string]interface{}{"mitre": f.Mitre, "severity": f.Sev},
			}
			ruleSet[f.ID] = rule
			rules = append(rules, rule)
		}
		res := sarifResult{
			RuleID:     f.ID,
			Level:      level(f.Sev),
			Message:    sarifMsg{Text: f.Desc},
			Properties: map[string]interface{}{"mitre": f.Mitre, "recommendation": f.Rec},
		}
		if f.Loc != "" {
			var l sarifLoc
			l.PhysicalLocation.ArtifactLocation.URI = f.Loc
			res.Locations = append(res.Locations, l)
		}
		results = append(results, res)
	}
	doc := map[string]interface{}{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]interface{}{
			{
				"tool": map[string]interface{}{
					"driver": map[string]interface{}{
						"name":           r.Tool,
						"version":        r.Version,
						"informationUri": "https://owlsec.org",
						"rules":          rules,
					},
				},
				"results": results,
			},
		},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(b)
}

// ============================ OEAPOL DOMAIN ENGINE ============================
// Offline EAPOL / IEEE 802.1X analyzer. Extracts validated EAPOL PDUs from
// 802.11 (radiotap/PPI, QoS/4-address aware), Ethernet/VLAN and SLL captures,
// decodes EAP (methods, identities) and EAPOL-Key frames in full (nonce, MIC,
// key data, PMKID KDE), groups them into authenticator↔supplicant sessions,
// and reports offline-crackable material, failed-auth bursts and weak EAP.
// Reads pcap (EAPOL frames) or hex.

const MITREID = "T1557 / T1040 (authentication capture & analysis, authorized labs)"
