package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"kotowatch/internal/eventlog"
	"kotowatch/internal/model"
)

func sampleAnalyzer(opt Options) *Analyzer {
	a := NewAnalyzer(opt)
	base := time.Date(2026, 12, 1, 9, 0, 0, 0, time.Local)
	ev := func(min int, e model.Event) model.Event {
		e.Timestamp = base.Add(time.Duration(min) * time.Minute)
		return e
	}
	add := func(e model.Event) { a.Add(eventlog.Record{Kind: eventlog.KindEvent, Event: &e}) }
	alert := func(sev, rule string, e model.Event) {
		a.Add(eventlog.Record{Kind: eventlog.KindAlert, Alert: &model.Alert{RuleID: rule, Severity: sev, Event: e}})
	}

	for i := 0; i < 3; i++ {
		add(ev(i, model.Event{Type: model.EventProcess, Action: "START", ProcessName: "bash", ParentName: "sshd", ExePath: "/usr/bin/bash"}))
	}
	add(ev(5, model.Event{Type: model.EventProcess, Action: "START", ProcessName: "evil", ExePath: "/tmp/evil", CommandLine: "/tmp/evil -x"}))
	conn := ev(10, model.Event{Type: model.EventNetwork, Action: "CONNECT", ProcessName: "curl", RemoteAddr: "203.0.113.5", RemotePort: 4444, Direction: "outbound"})
	add(conn)
	add(ev(11, model.Event{Type: model.EventNetwork, Action: "CONNECT", ProcessName: "curl", RemoteAddr: "127.0.0.1", RemotePort: 80, Direction: "outbound"}))
	add(ev(12, model.Event{Type: model.EventNetwork, Action: "ACCEPT", ProcessName: "sshd", LocalPort: 22, RemoteAddr: "198.51.100.7", Direction: "inbound"}))
	add(ev(13, model.Event{Type: model.EventDNS, Action: "QUERY", ProcessName: "curl", Domain: "Example.NGROK.io"}))
	del := ev(90, model.Event{Type: model.EventFile, Action: "DELETE", ProcessName: "rm", FilePath: "/home/u/doc/a.txt"})
	add(del)

	alert("CRITICAL", "suspicious_remote_port", conn)
	alert("CRITICAL", "suspicious_remote_port", conn)
	alert("LOW", "recon", ev(6, model.Event{Type: model.EventProcess, ProcessName: "whoami", CommandLine: "whoami"}))
	alert("HIGH", "file_deleted_in_watched_dir", del)
	return a
}

func TestAnalyze(t *testing.T) {
	r := sampleAnalyzer(Options{}).Result()
	if r.Events != 9 || r.Alerts != 4 {
		t.Fatalf("events=%d alerts=%d", r.Events, r.Alerts)
	}
	if r.Severities["CRITICAL"] != 2 || r.Rules[0].RuleID != "suspicious_remote_port" || r.Rules[0].Count != 2 {
		t.Errorf("rules = %+v", r.Rules)
	}
	if len(r.AlertGroups) != 3 || r.AlertGroups[0].Count != 2 || r.AlertGroups[0].Target != "[OUTBOUND] 203.0.113.5:4444" {
		t.Errorf("groups = %+v", r.AlertGroups)
	}
	if r.TopProcesses[0] != (Count{Key: "bash", N: 3}) {
		t.Errorf("procs = %+v", r.TopProcesses)
	}
	if len(r.RareProcesses) != 1 || r.RareProcesses[0].Key != "/tmp/evil" || r.RareProcesses[0].Extra != "/tmp/evil -x" {
		t.Errorf("rare = %+v", r.RareProcesses)
	}
	if len(r.TopDestinations) != 1 || r.TopDestinations[0].Extra != "public" {
		t.Errorf("dests = %+v (loopback must be excluded)", r.TopDestinations)
	}
	if len(r.Inbound) != 1 || r.Inbound[0].Key != ":22 ← 198.51.100.7" || r.Inbound[0].Extra != "sshd" {
		t.Errorf("inbound = %+v", r.Inbound)
	}
	if r.TopDomains[0].Key != "example.ngrok.io" {
		t.Errorf("domains = %+v", r.TopDomains)
	}
	if r.TimelineUnit != 5*time.Minute || len(r.Timeline) != 19 {
		t.Errorf("timeline unit=%v len=%d", r.TimelineUnit, len(r.Timeline))
	}
	sum := 0
	for _, b := range r.Timeline {
		sum += b.Events
	}
	if sum != r.Events {
		t.Errorf("timeline events = %d, want %d", sum, r.Events)
	}
}

func TestFilters(t *testing.T) {
	base := time.Date(2026, 12, 1, 9, 0, 0, 0, time.Local)
	r := sampleAnalyzer(Options{MinSeverity: "HIGH", Until: base.Add(30 * time.Minute)}).Result()
	if r.Alerts != 2 || r.Severities["LOW"] != 0 || r.Events != 8 {
		t.Errorf("alerts=%d events=%d sev=%v", r.Alerts, r.Events, r.Severities)
	}
}

func TestRenderers(t *testing.T) {
	v := BuildView(sampleAnalyzer(Options{}).Result(), 1)
	for name, render := range map[string]func(*bytes.Buffer) error{
		"text": func(b *bytes.Buffer) error { return RenderText(b, v) },
		"md":   func(b *bytes.Buffer) error { return RenderMarkdown(b, v) },
		"html": func(b *bytes.Buffer) error { return RenderHTML(b, v) },
	} {
		var b bytes.Buffer
		if err := render(&b); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out := b.String()
		for _, want := range []string{"suspicious_remote_port", "203.0.113.5:4444", "/tmp/evil", "CRITICAL"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s output lacks %q", name, want)
			}
		}
		if !strings.Contains(out, "重要度の高い順に 1 件") {
			t.Errorf("%s output lacks the max-alerts note", name)
		}
	}
}

func TestDispWidth(t *testing.T) {
	if dispWidth("abc") != 3 || dispWidth("件数") != 4 || dispWidth("→") != 1 {
		t.Error("dispWidth")
	}
	if got := truncate("あいうえお", 5); got != "あい…" {
		t.Errorf("truncate = %q", got)
	}
}
