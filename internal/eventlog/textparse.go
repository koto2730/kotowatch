package eventlog

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"kotowatch/internal/model"
)

// textParser reconstructs records from kotowatch's human-readable terminal output.
//
// Event lines carry only a time of day, so the date is taken from the most recent
// [ALERT] header (which has a full date), falling back to the file's modification
// date, and advanced by one day when the clock wraps past midnight.
type textParser struct {
	emit    func(Record)
	skipped int

	day      time.Time // midnight of the current date
	lastTime time.Time

	alert   *model.Alert // alert block being read
	lastAlt *model.Event // event of the previously emitted alert, to avoid double counting

	session *Session
}

var (
	ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

	eventRe  = regexp.MustCompile(`^\[(\d{2}:\d{2}:\d{2}(?:\.\d+)?)\] \[(PROC|NET |DNS |FILE)\] PID:(\d+)\s+(.*)$`)
	procRe   = regexp.MustCompile(`^(.*?)(?: \(Parent: (.*):(\d+)\))?\s*\| Cmd: (.*)$`)
	netRe    = regexp.MustCompile(`^(.*?)\s*\| (\S+) (\S+):(\d+) -> (\S+):(\d+)(?: \((.*)\))?$`)
	dnsRe    = regexp.MustCompile(`^(.*?)\s*\| QUERY (\S*) -> (.*)$`)
	fileRe   = regexp.MustCompile(`^(.*?)\s*\| (\S+)\s+(.*)$`)
	alertRe  = regexp.MustCompile(`^\[ALERT\] (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?) \| Severity: (\S+) \| Rule: (.*)$`)
	fieldRe  = regexp.MustCompile(`^  (\w+)\s*: (.*)$`)
	aProcRe  = regexp.MustCompile(`^(.*) \(PID: (\d+) / (?:Parent: (.*) \((\d+)\)|PPID: (\d+))\)$`)
	aNetRe   = regexp.MustCompile(`^\[(\w*)\] (\S+):(\d+) -> (\S+):(\d+)(?: \(Domain: (.*)\))?$`)
	aDNSRe   = regexp.MustCompile(`^(.*) \(Resolved: (.*)\)$`)
	aFileRe  = regexp.MustCompile(`^\[(\w+)\] (.*)$`)
	bannerRe = regexp.MustCompile(`kotowatch(?: (v\S+))? - .*\((\w+)/(\w+)\)`)
	rulesRe  = regexp.MustCompile(`^(.*) \((\d+) ルール読込済\)$`)
)

func newTextParser(fileMod time.Time, emit func(Record)) *textParser {
	y, m, d := fileMod.Date()
	return &textParser{emit: emit, day: time.Date(y, m, d, 0, 0, 0, 0, time.Local)}
}

func (p *textParser) line(raw string) {
	line := strings.TrimRight(ansiRe.ReplaceAllString(raw, ""), "\r\n")

	if p.alert != nil {
		if m := fieldRe.FindStringSubmatch(line); m != nil {
			p.alertField(m[1], strings.TrimSpace(m[2]))
			return
		}
		p.flushAlert()
	}

	trimmed := strings.TrimSpace(line)
	switch {
	case trimmed == "":
		return
	case strings.HasPrefix(trimmed, "[ALERT]"):
		m := alertRe.FindStringSubmatch(trimmed)
		if m == nil {
			p.skipped++
			return
		}
		ts, err := time.ParseInLocation("2006-01-02 15:04:05.999999999", m[1], time.Local)
		if err != nil {
			p.skipped++
			return
		}
		y, mo, d := ts.Date()
		p.day = time.Date(y, mo, d, 0, 0, 0, 0, time.Local)
		p.lastTime = ts
		p.alert = &model.Alert{RuleID: strings.TrimSpace(m[3]), Severity: m[2],
			Event: model.Event{Timestamp: ts, Type: model.EventProcess}}
	case strings.HasPrefix(trimmed, "["):
		if eventRe.MatchString(trimmed) {
			p.eventLine(trimmed)
		}
		// Other bracketed lines ([INFO], [ERROR], [WARN]) are status messages.
	default:
		p.bannerLine(trimmed)
	}
}

func (p *textParser) finish() { p.flushAlert() }

func (p *textParser) bannerLine(s string) {
	if m := bannerRe.FindStringSubmatch(s); m != nil {
		p.session = &Session{Version: m[1], OS: m[2], Arch: m[3], LogMode: "text"}
		return
	}
	if p.session == nil {
		return
	}
	key, val, ok := strings.Cut(s, ":")
	if !ok {
		if strings.Contains(s, "監視を開始しました") {
			p.session.Start = p.day
			p.emit(Record{Kind: KindSession, Session: p.session})
			p.session = nil
		}
		return
	}
	val = strings.TrimSpace(val)
	switch strings.TrimSpace(key) {
	case "管理者権限":
		p.session.Admin = strings.HasPrefix(val, "TRUE")
	case "収集エンジン":
		p.session.Collector = val
	case "ルール定義":
		if m := rulesRe.FindStringSubmatch(val); m != nil {
			p.session.Config = m[1]
			p.session.RuleCount, _ = strconv.Atoi(m[2])
		}
	}
}

func (p *textParser) clock(hms string) (time.Time, bool) {
	t, err := time.Parse("15:04:05.999999999", hms)
	if err != nil {
		return time.Time{}, false
	}
	ts := p.day.Add(time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute +
		time.Duration(t.Second())*time.Second + time.Duration(t.Nanosecond()))
	if !p.lastTime.IsZero() && p.lastTime.Sub(ts) > 12*time.Hour {
		p.day = p.day.AddDate(0, 0, 1)
		ts = ts.AddDate(0, 0, 1)
	}
	p.lastTime = ts
	return ts, true
}

func (p *textParser) eventLine(s string) {
	m := eventRe.FindStringSubmatch(s)
	ts, ok := p.clock(m[1])
	if !ok {
		p.skipped++
		return
	}
	pid, _ := strconv.ParseUint(m[3], 10, 32)
	ev := model.Event{Timestamp: ts, PID: uint32(pid)}
	rest := m[4]

	switch strings.TrimSpace(m[2]) {
	case "PROC":
		pm := procRe.FindStringSubmatch(rest)
		if pm == nil {
			p.skipped++
			return
		}
		ev.Type, ev.Action = model.EventProcess, "START"
		ev.ProcessName = strings.TrimSpace(pm[1])
		ev.ParentName = pm[2]
		ppid, _ := strconv.ParseUint(pm[3], 10, 32)
		ev.PPID = uint32(ppid)
		ev.CommandLine = pm[4]
	case "NET":
		nm := netRe.FindStringSubmatch(rest)
		if nm == nil {
			p.skipped++
			return
		}
		ev.Type = model.EventNetwork
		ev.ProcessName = strings.TrimSpace(nm[1])
		ev.Action = nm[2]
		ev.LocalAddr, ev.LocalPort = nm[3], parsePort(nm[4])
		ev.RemoteAddr, ev.RemotePort = nm[5], parsePort(nm[6])
		ev.Domain = nm[7]
		if strings.EqualFold(ev.Action, "ACCEPT") || strings.EqualFold(ev.Action, "LISTEN") {
			ev.Direction = "inbound"
		} else {
			ev.Direction = "outbound"
		}
	case "DNS":
		dm := dnsRe.FindStringSubmatch(rest)
		if dm == nil {
			p.skipped++
			return
		}
		ev.Type, ev.Action = model.EventDNS, "QUERY"
		ev.ProcessName = strings.TrimSpace(dm[1])
		ev.Domain, ev.RemoteAddr = dm[2], dm[3]
	case "FILE":
		fm := fileRe.FindStringSubmatch(rest)
		if fm == nil {
			p.skipped++
			return
		}
		ev.Type = model.EventFile
		ev.ProcessName = strings.TrimSpace(fm[1])
		ev.Action, ev.FilePath = fm[2], fm[3]
	}
	p.emit(Record{Kind: KindEvent, Event: &ev})
}

func (p *textParser) alertField(key, val string) {
	ev := &p.alert.Event
	switch key {
	case "Message":
		p.alert.Description = val
	case "Process":
		if m := aProcRe.FindStringSubmatch(val); m != nil {
			ev.ProcessName = m[1]
			pid, _ := strconv.ParseUint(m[2], 10, 32)
			ev.PID = uint32(pid)
			ev.ParentName = m[3]
			ppid := m[4]
			if ppid == "" {
				ppid = m[5]
			}
			pp, _ := strconv.ParseUint(ppid, 10, 32)
			ev.PPID = uint32(pp)
		} else {
			ev.ProcessName = val
		}
	case "User":
		ev.User = val
	case "Command":
		ev.CommandLine = val
	case "ExePath":
		ev.ExePath = val
	case "Network":
		ev.Type = model.EventNetwork
		if m := aNetRe.FindStringSubmatch(val); m != nil {
			ev.Direction = strings.ToLower(m[1])
			ev.LocalAddr, ev.LocalPort = m[2], parsePort(m[3])
			ev.RemoteAddr, ev.RemotePort = m[4], parsePort(m[5])
			ev.Domain = m[6]
			if ev.Direction == "inbound" {
				ev.Action = "ACCEPT"
			} else {
				ev.Action = "CONNECT"
			}
		}
	case "DNS":
		ev.Type, ev.Action = model.EventDNS, "QUERY"
		if m := aDNSRe.FindStringSubmatch(val); m != nil {
			ev.Domain, ev.RemoteAddr = m[1], m[2]
		} else {
			ev.Domain = val
		}
	case "File":
		ev.Type = model.EventFile
		if m := aFileRe.FindStringSubmatch(val); m != nil {
			ev.Action, ev.FilePath = m[1], m[2]
		} else {
			ev.FilePath = val
		}
	}
}

// flushAlert emits the pending alert. In terminal output an event that triggers
// alerts is printed only as its alerts, so an event record is synthesized once per
// event (several alerts for the same event share one).
func (p *textParser) flushAlert() {
	if p.alert == nil {
		return
	}
	a := p.alert
	p.alert = nil
	if a.Event.Type == model.EventProcess && a.Event.Action == "" {
		a.Event.Action = "START"
	}
	if p.lastAlt == nil || !sameEvent(*p.lastAlt, a.Event) {
		ev := a.Event
		p.emit(Record{Kind: KindEvent, Event: &ev})
		p.lastAlt = &ev
	}
	p.emit(Record{Kind: KindAlert, Alert: a})
}

func sameEvent(a, b model.Event) bool {
	return a.Timestamp.Equal(b.Timestamp) && a.PID == b.PID && a.Type == b.Type &&
		a.Action == b.Action && a.FilePath == b.FilePath && a.RemoteAddr == b.RemoteAddr &&
		a.RemotePort == b.RemotePort && a.Domain == b.Domain && a.CommandLine == b.CommandLine
}

func parsePort(s string) uint16 {
	n, _ := strconv.ParseUint(s, 10, 16)
	return uint16(n)
}
