package eventlog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf16"

	"kotowatch/internal/model"
)

// Input formats detected by ReadFile.
const (
	FormatJSONL    = "jsonl"    // kotowatch --log
	FormatAlertLog = "alertlog" // alert_actions.log_file (alerts only, one object per alert)
	FormatText     = "text"     // redirected terminal output
)

// ReadStats summarizes one parsed file.
type ReadStats struct {
	Path    string
	Format  string
	Lines   int
	Records int
	Skipped int // lines that looked like data but could not be parsed
}

const maxLine = 16 * 1024 * 1024

// ReadFile parses a kotowatch log and calls fn for every record in file order.
// Both the JSON Lines log written by --log and redirected terminal output
// (with or without ANSI colors, UTF-8 or UTF-16) are accepted.
func ReadFile(path string, fn func(Record)) (ReadStats, error) {
	st := ReadStats{Path: path}
	f, err := os.Open(path)
	if err != nil {
		return st, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return st, err
	}

	br := bufio.NewReaderSize(f, 64*1024)
	head, _ := br.Peek(4)
	var r io.Reader = br
	switch {
	case bytes.HasPrefix(head, []byte{0xFF, 0xFE}), bytes.HasPrefix(head, []byte{0xFE, 0xFF}):
		// PowerShell 5.x "> file" writes UTF-16. Convert it whole; such logs are small enough.
		raw, err := io.ReadAll(br)
		if err != nil {
			return st, err
		}
		r = strings.NewReader(decodeUTF16(raw))
	case bytes.HasPrefix(head, []byte{0xEF, 0xBB, 0xBF}):
		br.Discard(3)
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxLine)

	// Detect the format from the first non-blank line.
	var first string
	for sc.Scan() {
		st.Lines++
		first = strings.TrimSpace(sc.Text())
		if first != "" {
			break
		}
	}
	if first == "" {
		st.Format = FormatJSONL
		return st, sc.Err()
	}

	if strings.HasPrefix(first, "{") {
		jp := &jsonParser{st: &st, fn: fn}
		jp.line(first)
		for sc.Scan() {
			st.Lines++
			if line := strings.TrimSpace(sc.Text()); line != "" {
				jp.line(line)
			}
		}
		st.Format = FormatJSONL
		if jp.alertLog && !jp.kinded {
			st.Format = FormatAlertLog
		}
	} else {
		st.Format = FormatText
		tp := newTextParser(info.ModTime(), func(rec Record) { st.Records++; fn(rec) })
		tp.line(first)
		for sc.Scan() {
			st.Lines++
			tp.line(sc.Text())
		}
		tp.finish()
		st.Skipped = tp.skipped
	}
	if err := sc.Err(); err != nil {
		return st, fmt.Errorf("%s: %w", path, err)
	}
	return st, nil
}

// jsonParser reads both JSON Lines flavors written by kotowatch: records with a
// "kind" field (--log), and bare alert objects (alert_actions.log_file).
type jsonParser struct {
	st       *ReadStats
	fn       func(Record)
	kinded   bool
	alertLog bool
	lastEv   *model.Event
}

// alertLogLine is one entry of alert_actions.log_file.
type alertLogLine struct {
	RuleID      string      `json:"rule_id"`
	Severity    string      `json:"severity"`
	Description string      `json:"description"`
	Killed      bool        `json:"killed"`
	Event       model.Event `json:"event"`
}

func (p *jsonParser) emit(r Record) {
	p.st.Records++
	p.fn(r)
}

func (p *jsonParser) line(line string) {
	var probe struct {
		Kind   string `json:"kind"`
		RuleID string `json:"rule_id"`
	}
	if err := json.Unmarshal([]byte(line), &probe); err != nil {
		p.st.Skipped++ // e.g. a final line truncated by a crash
		return
	}
	if probe.Kind == "" && probe.RuleID != "" {
		var al alertLogLine
		if err := json.Unmarshal([]byte(line), &al); err != nil {
			p.st.Skipped++
			return
		}
		p.alertLog = true
		// The alert log holds no plain events; count each alerted event once
		// (several rules can fire on the same event).
		if p.lastEv == nil || !sameEvent(*p.lastEv, al.Event) {
			ev := al.Event
			p.emit(Record{Kind: KindEvent, Event: &ev})
			p.lastEv = &ev
		}
		p.emit(Record{Kind: KindAlert, Killed: al.Killed, Alert: &model.Alert{
			RuleID: al.RuleID, Severity: al.Severity, Description: al.Description, Event: al.Event}})
		return
	}

	var rec Record
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		p.st.Skipped++
		return
	}
	switch {
	case rec.Kind == KindSession && rec.Session != nil,
		rec.Kind == KindEvent && rec.Event != nil,
		rec.Kind == KindAlert && rec.Alert != nil:
		p.kinded = true
		p.emit(rec)
	default:
		p.st.Skipped++
	}
}

func decodeUTF16(b []byte) string {
	bigEndian := len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF
	if len(b) >= 2 {
		b = b[2:]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		if bigEndian {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
	}
	return string(utf16.Decode(u))
}
