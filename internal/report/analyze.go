// Package report aggregates kotowatch log records into a summary report
// and renders it as text, Markdown or HTML.
package report

import (
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"kotowatch/internal/eventlog"
	"kotowatch/internal/model"
)

// Options control filtering and the size of ranked lists.
type Options struct {
	Since, Until time.Time // zero = unbounded
	MinSeverity  string    // alerts below this are dropped ("" = all)
	TopN         int
}

// Count is a ranked key with its number of occurrences.
type Count struct {
	Key   string
	Extra string // secondary info (e.g. scope of an address, sample command)
	N     int
}

// RuleStat summarizes all alerts of one rule.
type RuleStat struct {
	RuleID      string
	Severity    string
	Description string
	Count       int
	Processes   int // distinct process names
	First, Last time.Time
}

// AlertGroup collapses repeated alerts with the same rule, process and target.
type AlertGroup struct {
	RuleID      string
	Severity    string
	Description string
	Process     string
	Parent      string
	User        string
	Target      string // command line, connection, domain or file path
	Count       int
	First, Last time.Time
}

// Bucket is one slot of the activity timeline.
type Bucket struct {
	Start  time.Time
	Events int
	Alerts int
}

// Report is the result of Analyze.
type Report struct {
	Generated time.Time
	Options   Options
	Sources   []eventlog.ReadStats
	Sessions  []eventlog.Session

	Start, End time.Time
	Events     int
	EventTypes map[model.EventType]int
	Alerts     int
	Severities map[string]int
	Killed     int // alerts whose process was terminated by kill_process

	Rules       []RuleStat
	AlertGroups []AlertGroup

	TopProcesses    []Count // process starts by name
	TopParentChild  []Count // "parent → child"
	RareProcesses   []Count // executables started exactly once
	TopUsers        []Count
	TopNetProcesses []Count
	TopDestinations []Count // remote host:port, Extra = scope
	Inbound         []Count // inbound connections by local port / remote address
	TopDomains      []Count
	FileActions     []Count
	TopFileDirs     []Count
	TopFileProcs    []Count
	DeletedFiles    []Count

	Timeline     []Bucket
	TimelineUnit time.Duration

	AlertsOnly bool // the log only kept alerted events
}

// SeverityRank orders severities; unknown values rank lowest.
func SeverityRank(s string) int {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	}
	return 0
}

// Severities lists known severities from highest to lowest.
var Severities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}

// Analyzer accumulates records. Feed it with Add, then call Result.
type Analyzer struct {
	opt Options
	r   Report

	rules       map[string]*RuleStat
	ruleProcs   map[string]map[string]bool
	groups      map[string]*AlertGroup
	procs       map[string]int
	procSample  map[string]string
	parentChild map[string]int
	users       map[string]int
	netProcs    map[string]int
	dests       map[string]int
	inbound     map[string]int
	domains     map[string]int
	fileActs    map[string]int
	fileDirs    map[string]int
	fileProcs   map[string]int
	deleted     map[string]int
	eventMins   map[int64]int // events per Unix minute
	alertMins   map[int64]int
}

// NewAnalyzer creates an empty Analyzer.
func NewAnalyzer(opt Options) *Analyzer {
	if opt.TopN <= 0 {
		opt.TopN = 15
	}
	return &Analyzer{
		opt: opt,
		r: Report{
			Options:    opt,
			EventTypes: map[model.EventType]int{},
			Severities: map[string]int{},
		},
		rules:       map[string]*RuleStat{},
		ruleProcs:   map[string]map[string]bool{},
		groups:      map[string]*AlertGroup{},
		procs:       map[string]int{},
		procSample:  map[string]string{},
		parentChild: map[string]int{},
		users:       map[string]int{},
		netProcs:    map[string]int{},
		dests:       map[string]int{},
		inbound:     map[string]int{},
		domains:     map[string]int{},
		fileActs:    map[string]int{},
		fileDirs:    map[string]int{},
		fileProcs:   map[string]int{},
		deleted:     map[string]int{},
		eventMins:   map[int64]int{},
		alertMins:   map[int64]int{},
	}
}

// AddSource records statistics about a parsed input file.
func (a *Analyzer) AddSource(st eventlog.ReadStats) { a.r.Sources = append(a.r.Sources, st) }

func (a *Analyzer) inRange(t time.Time) bool {
	if !a.opt.Since.IsZero() && t.Before(a.opt.Since) {
		return false
	}
	if !a.opt.Until.IsZero() && t.After(a.opt.Until) {
		return false
	}
	return true
}

func (a *Analyzer) span(t time.Time) {
	if t.IsZero() {
		return
	}
	if a.r.Start.IsZero() || t.Before(a.r.Start) {
		a.r.Start = t
	}
	if t.After(a.r.End) {
		a.r.End = t
	}
}

// Add folds one record into the report.
func (a *Analyzer) Add(rec eventlog.Record) {
	switch rec.Kind {
	case eventlog.KindSession:
		s := *rec.Session
		if s.LogMode == "alerts" {
			a.r.AlertsOnly = true
		}
		a.r.Sessions = append(a.r.Sessions, s)
	case eventlog.KindEvent:
		if a.inRange(rec.Event.Timestamp) {
			a.addEvent(*rec.Event)
		}
	case eventlog.KindAlert:
		if a.inRange(rec.Alert.Event.Timestamp) && a.addAlert(*rec.Alert) && rec.Killed {
			a.r.Killed++
		}
	}
}

func (a *Analyzer) addEvent(ev model.Event) {
	a.span(ev.Timestamp)
	a.r.Events++
	a.r.EventTypes[ev.Type]++
	a.eventMins[ev.Timestamp.Unix()/60]++
	name := orDash(ev.ProcessName)
	if ev.User != "" {
		a.users[ev.User]++
	}

	switch ev.Type {
	case model.EventProcess:
		a.procs[name]++
		key := ev.ExePath
		if key == "" {
			key = name
		}
		if _, ok := a.procSample[key]; !ok {
			a.procSample[key] = firstNonEmpty(ev.CommandLine, ev.ExePath)
		}
		a.procs["\x00exe:"+key]++
		if ev.ParentName != "" {
			a.parentChild[ev.ParentName+" → "+name]++
		}
	case model.EventNetwork:
		if strings.EqualFold(ev.Direction, "inbound") {
			a.inbound[strconv.Itoa(int(ev.LocalPort))+"\x00"+ev.RemoteAddr+"\x00"+name]++
			return
		}
		a.netProcs[name]++
		if isLoopback(ev.RemoteAddr) {
			return
		}
		a.dests[hostPort(ev.RemoteAddr, ev.RemotePort)+"\x00"+ev.Domain]++
		if ev.Domain != "" {
			a.domains[strings.ToLower(ev.Domain)]++
		}
	case model.EventDNS:
		if ev.Domain != "" {
			a.domains[strings.ToLower(ev.Domain)]++
		}
	case model.EventFile:
		a.fileActs[orDash(ev.Action)]++
		a.fileProcs[name]++
		if ev.FilePath != "" {
			a.fileDirs[filepath.Dir(ev.FilePath)]++
			if strings.EqualFold(ev.Action, "DELETE") {
				a.deleted[ev.FilePath]++
			}
		}
	}
}

// addAlert reports whether the alert passed the severity filter.
func (a *Analyzer) addAlert(al model.Alert) bool {
	sev := strings.ToUpper(al.Severity)
	if a.opt.MinSeverity != "" && SeverityRank(sev) < SeverityRank(a.opt.MinSeverity) {
		return false
	}
	ev := al.Event
	a.span(ev.Timestamp)
	a.r.Alerts++
	a.r.Severities[sev]++
	a.alertMins[ev.Timestamp.Unix()/60]++

	rs := a.rules[al.RuleID]
	if rs == nil {
		rs = &RuleStat{RuleID: al.RuleID, Severity: sev, Description: al.Description, First: ev.Timestamp}
		a.rules[al.RuleID] = rs
		a.ruleProcs[al.RuleID] = map[string]bool{}
	}
	rs.Count++
	if ev.Timestamp.Before(rs.First) {
		rs.First = ev.Timestamp
	}
	if ev.Timestamp.After(rs.Last) {
		rs.Last = ev.Timestamp
	}
	a.ruleProcs[al.RuleID][ev.ProcessName] = true

	target := alertTarget(ev)
	key := al.RuleID + "\x00" + ev.ProcessName + "\x00" + target
	g := a.groups[key]
	if g == nil {
		g = &AlertGroup{RuleID: al.RuleID, Severity: sev, Description: al.Description,
			Process: orDash(ev.ProcessName), Parent: ev.ParentName, User: ev.User,
			Target: target, First: ev.Timestamp}
		a.groups[key] = g
	}
	g.Count++
	if ev.Timestamp.Before(g.First) {
		g.First = ev.Timestamp
	}
	if ev.Timestamp.After(g.Last) {
		g.Last = ev.Timestamp
	}
	return true
}

func alertTarget(ev model.Event) string {
	switch ev.Type {
	case model.EventNetwork:
		s := "[" + strings.ToUpper(ev.Direction) + "] " + hostPort(ev.RemoteAddr, ev.RemotePort)
		if strings.EqualFold(ev.Direction, "inbound") {
			s = "[INBOUND] " + hostPort(ev.RemoteAddr, ev.RemotePort) + " -> :" + strconv.Itoa(int(ev.LocalPort))
		}
		if ev.Domain != "" {
			s += " (" + ev.Domain + ")"
		}
		return s
	case model.EventDNS:
		return "DNS " + ev.Domain
	case model.EventFile:
		return "[" + ev.Action + "] " + ev.FilePath
	}
	return firstNonEmpty(ev.CommandLine, ev.ExePath)
}

// Result finalizes and returns the report.
func (a *Analyzer) Result() *Report {
	r := &a.r
	r.Generated = time.Now()
	n := a.opt.TopN

	for id, rs := range a.rules {
		rs.Processes = len(a.ruleProcs[id])
		r.Rules = append(r.Rules, *rs)
	}
	sort.Slice(r.Rules, func(i, j int) bool {
		x, y := r.Rules[i], r.Rules[j]
		if SeverityRank(x.Severity) != SeverityRank(y.Severity) {
			return SeverityRank(x.Severity) > SeverityRank(y.Severity)
		}
		if x.Count != y.Count {
			return x.Count > y.Count
		}
		return x.RuleID < y.RuleID
	})

	for _, g := range a.groups {
		r.AlertGroups = append(r.AlertGroups, *g)
	}
	sort.Slice(r.AlertGroups, func(i, j int) bool {
		x, y := r.AlertGroups[i], r.AlertGroups[j]
		if SeverityRank(x.Severity) != SeverityRank(y.Severity) {
			return SeverityRank(x.Severity) > SeverityRank(y.Severity)
		}
		if !x.First.Equal(y.First) {
			return x.First.Before(y.First)
		}
		return x.Target < y.Target
	})

	names := map[string]int{}
	var rare []Count
	for k, v := range a.procs {
		if exe, ok := strings.CutPrefix(k, "\x00exe:"); ok {
			if v == 1 {
				rare = append(rare, Count{Key: exe, Extra: a.procSample[exe], N: 1})
			}
			continue
		}
		names[k] = v
	}
	sort.Slice(rare, func(i, j int) bool { return rare[i].Key < rare[j].Key })
	if len(rare) > n*2 {
		rare = rare[:n*2]
	}
	r.RareProcesses = rare

	r.TopProcesses = top(names, n)
	r.TopParentChild = top(a.parentChild, n)
	r.TopUsers = top(a.users, n)
	r.TopNetProcesses = top(a.netProcs, n)
	r.TopDestinations = topSplit(a.dests, n, func(c *Count, parts []string) {
		c.Key = parts[0]
		host, _, _ := net.SplitHostPort(parts[0])
		c.Extra = addrScope(host)
		if parts[1] != "" {
			c.Extra += " / " + parts[1]
		}
	})
	r.Inbound = topSplit(a.inbound, n, func(c *Count, parts []string) {
		c.Key = ":" + parts[0] + " ← " + parts[1]
		c.Extra = parts[2]
	})
	r.TopDomains = top(a.domains, n)
	r.FileActions = top(a.fileActs, n)
	r.TopFileDirs = top(a.fileDirs, n)
	r.TopFileProcs = top(a.fileProcs, n)
	r.DeletedFiles = top(a.deleted, n)

	r.Timeline, r.TimelineUnit = buildTimeline(r.Start, r.End, a.eventMins, a.alertMins)
	return r
}

func buildTimeline(start, end time.Time, events, alerts map[int64]int) ([]Bucket, time.Duration) {
	if start.IsZero() {
		return nil, 0
	}
	span := end.Sub(start)
	var unit time.Duration
	switch {
	case span <= 2*time.Hour:
		unit = 5 * time.Minute
	case span <= 12*time.Hour:
		unit = 30 * time.Minute
	case span <= 3*24*time.Hour:
		unit = time.Hour
	case span <= 14*24*time.Hour:
		unit = 6 * time.Hour
	default:
		unit = 24 * time.Hour
	}
	first := truncateLocal(start, unit)
	count := int(end.Sub(first)/unit) + 1
	buckets := make([]Bucket, count)
	for i := range buckets {
		buckets[i].Start = first.Add(time.Duration(i) * unit)
	}
	idx := func(t time.Time) int {
		i := int(t.Sub(first) / unit)
		return min(max(i, 0), count-1)
	}
	for m, n := range events {
		buckets[idx(time.Unix(m*60, 0))].Events += n
	}
	for m, n := range alerts {
		buckets[idx(time.Unix(m*60, 0))].Alerts += n
	}
	return buckets, unit
}

// truncateLocal rounds t down to unit, aligned to local midnight for day-sized units.
func truncateLocal(t time.Time, unit time.Duration) time.Time {
	y, m, d := t.Date()
	midnight := time.Date(y, m, d, 0, 0, 0, 0, t.Location())
	return midnight.Add(t.Sub(midnight) / unit * unit)
}

func top(m map[string]int, n int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{Key: k, N: v})
	}
	sortCounts(out)
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func topSplit(m map[string]int, n int, fill func(*Count, []string)) []Count {
	out := top(m, len(m))
	for i := range out {
		fill(&out[i], strings.Split(out[i].Key, "\x00"))
	}
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func sortCounts(c []Count) {
	sort.Slice(c, func(i, j int) bool {
		if c[i].N != c[j].N {
			return c[i].N > c[j].N
		}
		return c[i].Key < c[j].Key
	})
}

func hostPort(addr string, port uint16) string {
	return net.JoinHostPort(addr, strconv.Itoa(int(port)))
}

func isLoopback(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

func addrScope(addr string) string {
	ip := net.ParseIP(addr)
	switch {
	case ip == nil:
		return "?"
	case ip.IsLoopback():
		return "loopback"
	case ip.IsPrivate(), ip.IsLinkLocalUnicast():
		return "private"
	}
	return "public"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
