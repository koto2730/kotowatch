package eventlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"kotowatch/internal/model"
)

func readAll(t *testing.T, path string) ([]Record, ReadStats) {
	t.Helper()
	var recs []Record
	st, err := ReadFile(path, func(r Record) { recs = append(recs, r) })
	if err != nil {
		t.Fatal(err)
	}
	return recs, st
}

func TestJSONLRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "log.jsonl")
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	ev := model.Event{Timestamp: ts, Type: model.EventNetwork, Action: "CONNECT", PID: 42,
		ProcessName: "curl", RemoteAddr: "2001:db8::1", RemotePort: 443, Direction: "outbound"}
	w.WriteSession(Session{Start: ts, OS: "linux", LogMode: "all"})
	w.WriteEvent(ev)
	w.WriteAlert(model.Alert{RuleID: "cli_transfer_outbound", Severity: "MEDIUM", Event: ev,
		Actions: model.RuleActionOverrides{WebhookURL: "https://hooks.example/secret"}})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// A truncated final line (e.g. after a crash) must be skipped, not fatal.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"kind":"event","event":{"ts":`)
	f.Close()

	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "secret") {
		t.Fatal("rule actions (webhook URL) leaked into the log")
	}

	recs, st := readAll(t, path)
	if st.Format != FormatJSONL || st.Records != 3 || st.Skipped != 1 {
		t.Fatalf("stats = %+v", st)
	}
	if recs[1].Event.RemoteAddr != "2001:db8::1" || !recs[1].Event.Timestamp.Equal(ts) {
		t.Fatalf("event = %+v", recs[1].Event)
	}
	if recs[2].Alert.RuleID != "cli_transfer_outbound" || recs[2].Alert.Event.PID != 42 {
		t.Fatalf("alert = %+v", recs[2].Alert)
	}
}

const sampleText = "================================================================================\n" +
	"  \x1b[36mkotowatch v0.2.0\x1b[0m - Real-Time Process, Network & File Security Monitor (windows/amd64)\n" +
	"================================================================================\n" +
	"  管理者権限 : \x1b[32mTRUE (システム全体監視有効)\x1b[0m\n" +
	"  収集エンジン: ETW\n" +
	"  ルール定義 : rules.yaml (20 ルール読込済)\n" +
	"  Ctrl+C で終了します。監視を開始しました...\n" +
	"\n" +
	"\x1b[90m[23:59:58.886] [PROC] PID:38668  git.exe              (Parent: Code Helper.exe:2196) | Cmd: \"C:\\Program Files\\Git\\cmd\\git.exe\" status\x1b[0m\r\n" +
	"\x1b[36m[23:59:59.095] [NET ] PID:32016  eServiceHost.exe     | CONNECT 100.90.126.159:51740 -> 91.228.167.200:443 (example.com)\x1b[0m\n" +
	"\x1b[36m[00:00:01.100] [DNS ] PID:1      svchost.exe          | QUERY example.com -> 93.184.216.34\x1b[0m\n" +
	"\x1b[33m[00:00:02.000] [FILE] PID:0      -                    | DELETE C:\\Users\\User\\Documents\\a b.txt\x1b[0m\n" +
	"\n" +
	"\x1b[31;1m[ALERT] 2026-10-25 03:53:50.096 | Severity: HIGH | Rule: shell_outbound_connection\x1b[0m\n" +
	"  Message : シェルやスクリプトエンジンからの外部サーバ通信を検知\n" +
	"  Process : curl.exe (PID: 20280 / Parent: powershell.exe (8084))\n" +
	"  User    : DESKTOP\\User\n" +
	"  Command : \"C:\\Windows\\system32\\curl.exe\" -s https://example.com\n" +
	"  Network : [OUTBOUND] 100.90.126.159:51745 -> 172.66.147.243:443\n" +
	"\n" +
	"\x1b[33;1m[ALERT] 2026-10-25 03:53:50.096 | Severity: MEDIUM | Rule: cli_transfer_outbound\x1b[0m\n" +
	"  Message : CLI通信ツール\n" +
	"  Process : curl.exe (PID: 20280 / Parent: powershell.exe (8084))\n" +
	"  User    : DESKTOP\\User\n" +
	"  Command : \"C:\\Windows\\system32\\curl.exe\" -s https://example.com\n" +
	"  Network : [OUTBOUND] 100.90.126.159:51745 -> 172.66.147.243:443\n" +
	"\n" +
	"\x1b[33;1m[ALERT] 2026-10-25 03:54:00.000 | Severity: MEDIUM | Rule: command_file_deletion\x1b[0m\n" +
	"  Message : 削除\n" +
	"  Process : cmd.exe (PID: 22836 / PPID: 28608)\n" +
	"  Command : cmd /c del x.txt\n" +
	"\n" +
	"\x1b[32m[INFO] kotowatch を終了しました。\x1b[0m\n"

func TestTextParse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.txt")
	os.WriteFile(path, []byte(sampleText), 0o600)
	mod := time.Date(2026, 10, 24, 12, 0, 0, 0, time.Local)
	os.Chtimes(path, mod, mod)

	recs, st := readAll(t, path)
	if st.Format != FormatText || st.Skipped != 0 {
		t.Fatalf("stats = %+v", st)
	}
	var kinds []string
	for _, r := range recs {
		kinds = append(kinds, r.Kind)
	}
	// session, 4 events, then (event, alert, alert) for the shared curl event, (event, alert) for cmd.
	want := []string{"session", "event", "event", "event", "event", "event", "alert", "alert", "event", "alert"}
	if len(kinds) != len(want) {
		t.Fatalf("kinds = %v", kinds)
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("kinds = %v", kinds)
		}
	}

	s := recs[0].Session
	if s.Version != "v0.2.0" || s.OS != "windows" || !s.Admin || s.Collector != "ETW" || s.RuleCount != 20 {
		t.Errorf("session = %+v", s)
	}
	proc := recs[1].Event
	if proc.ProcessName != "git.exe" || proc.ParentName != "Code Helper.exe" || proc.PPID != 2196 ||
		proc.CommandLine != `"C:\Program Files\Git\cmd\git.exe" status` {
		t.Errorf("proc = %+v", proc)
	}
	if got := proc.Timestamp.Format("2006-01-02 15:04:05"); got != "2026-10-24 23:59:58" {
		t.Errorf("proc time = %s", got)
	}
	net := recs[2].Event
	if net.RemoteAddr != "91.228.167.200" || net.RemotePort != 443 || net.Domain != "example.com" || net.Direction != "outbound" {
		t.Errorf("net = %+v", net)
	}
	dns := recs[3].Event
	if dns.Domain != "example.com" || dns.Timestamp.Day() != 25 { // rolled past midnight
		t.Errorf("dns = %+v", dns)
	}
	file := recs[4].Event
	if file.Action != "DELETE" || file.FilePath != `C:\Users\User\Documents\a b.txt` {
		t.Errorf("file = %+v", file)
	}
	al := recs[6].Alert
	if al.RuleID != "shell_outbound_connection" || al.Severity != "HIGH" || al.Event.PID != 20280 ||
		al.Event.ParentName != "powershell.exe" || al.Event.RemotePort != 443 || al.Event.Type != model.EventNetwork {
		t.Errorf("alert = %+v", al)
	}
	cmdAlert := recs[9].Alert
	if cmdAlert.Event.PPID != 28608 || cmdAlert.Event.Type != model.EventProcess || cmdAlert.Event.CommandLine != "cmd /c del x.txt" {
		t.Errorf("cmd alert = %+v", cmdAlert)
	}
}

func TestTextParseUTF16(t *testing.T) {
	u := utf16.Encode([]rune(sampleText))
	b := []byte{0xFF, 0xFE}
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	path := filepath.Join(t.TempDir(), "ps.txt")
	os.WriteFile(path, b, 0o600)
	recs, st := readAll(t, path)
	if st.Format != FormatText || len(recs) != 10 {
		t.Fatalf("stats = %+v, records = %d", st, len(recs))
	}
}

func TestAlertLog(t *testing.T) {
	// alert_actions.log_file written by the v0.2.0 dispatcher.
	lines := `{"timestamp":"2026-10-27T10:00:00+09:00","rule_id":"suspicious_remote_port","severity":"CRITICAL","description":"C2","killed":true,"event":{"timestamp":"2026-10-27T10:00:00+09:00","type":"NET","action":"CONNECT","pid":7,"ppid":1,"process_name":"nc","remote_addr":"203.0.113.9","remote_port":4444,"direction":"outbound"}}
{"timestamp":"2026-10-27T10:00:00+09:00","rule_id":"cli_transfer_outbound","severity":"MEDIUM","description":"CLI","event":{"timestamp":"2026-10-27T10:00:00+09:00","type":"NET","action":"CONNECT","pid":7,"ppid":1,"process_name":"nc","remote_addr":"203.0.113.9","remote_port":4444,"direction":"outbound"}}
`
	path := filepath.Join(t.TempDir(), "kotowatch_alerts.jsonl")
	os.WriteFile(path, []byte(lines), 0o600)
	recs, st := readAll(t, path)
	if st.Format != FormatAlertLog || st.Skipped != 0 || len(recs) != 3 {
		t.Fatalf("stats = %+v, records = %d", st, len(recs))
	}
	if recs[0].Kind != KindEvent || recs[0].Event.ProcessName != "nc" || recs[0].Event.RemotePort != 4444 {
		t.Errorf("event = %+v", recs[0].Event)
	}
	if !recs[1].Killed || recs[1].Alert.RuleID != "suspicious_remote_port" || recs[2].Killed {
		t.Errorf("alerts = %+v / %+v", recs[1], recs[2])
	}
}
