// Package eventlog persists kotowatch events and alerts as JSON Lines and
// reads them back (also accepting kotowatch's plain terminal output) for reporting.
package eventlog

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"kotowatch/internal/model"
)

// Record kinds.
const (
	KindSession = "session"
	KindEvent   = "event"
	KindAlert   = "alert"
)

// Session describes one kotowatch run; it is written once at startup.
type Session struct {
	Start     time.Time `json:"start"`
	Version   string    `json:"version,omitempty"`
	Host      string    `json:"host,omitempty"`
	OS        string    `json:"os,omitempty"`
	Arch      string    `json:"arch,omitempty"`
	Collector string    `json:"collector,omitempty"`
	Admin     bool      `json:"admin"`
	Config    string    `json:"config,omitempty"`
	RuleCount int       `json:"rule_count,omitempty"`
	LogMode   string    `json:"log_mode,omitempty"` // "all" or "alerts"
}

// Record is one line of the JSON Lines log. Exactly one of Session, Event, Alert is set,
// matching Kind.
type Record struct {
	Kind    string       `json:"kind"`
	Session *Session     `json:"session,omitempty"`
	Event   *model.Event `json:"event,omitempty"`
	Alert   *model.Alert `json:"alert,omitempty"`

	// Killed is set for alerts read from an alert_actions.log_file whose process was terminated.
	Killed bool `json:"-"`
}

// Time returns the record's timestamp.
func (r Record) Time() time.Time {
	switch {
	case r.Event != nil:
		return r.Event.Timestamp
	case r.Alert != nil:
		return r.Alert.Event.Timestamp
	case r.Session != nil:
		return r.Session.Start
	}
	return time.Time{}
}

// Writer appends records to a JSON Lines file. It is safe for concurrent use.
type Writer struct {
	mu  sync.Mutex
	f   *os.File
	bw  *bufio.Writer
	enc *json.Encoder
}

// Open opens (creating if needed) path for appending.
func Open(path string) (*Writer, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	bw := bufio.NewWriterSize(f, 64*1024)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	return &Writer{f: f, bw: bw, enc: enc}, nil
}

func (w *Writer) write(r Record) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.enc.Encode(r)
}

// WriteSession records the start of a monitoring session.
func (w *Writer) WriteSession(s Session) error {
	return w.write(Record{Kind: KindSession, Session: &s})
}

// WriteEvent records an observed event.
func (w *Writer) WriteEvent(ev model.Event) error {
	return w.write(Record{Kind: KindEvent, Event: &ev})
}

// WriteAlert records a rule match.
func (w *Writer) WriteAlert(a model.Alert) error { return w.write(Record{Kind: KindAlert, Alert: &a}) }

// Flush writes buffered records to disk.
func (w *Writer) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.bw.Flush()
}

// Close flushes and closes the file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	ferr := w.bw.Flush()
	cerr := w.f.Close()
	if ferr != nil {
		return ferr
	}
	return cerr
}
