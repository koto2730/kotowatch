package report

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"kotowatch/internal/eventlog"
	"kotowatch/internal/model"
)

const timeFmt = "2006-01-02 15:04:05"

// Cell is one table cell. Severity marks a severity badge; Bar marks a count
// that HTML renders with a proportional bar.
type Cell struct {
	Text     string
	Severity bool
	Bar      int
	Mono     bool
	NoWrap   bool
}

// Table is a titled table inside a section.
type Table struct {
	Title   string
	Note    string
	Headers []string
	Rows    [][]Cell
	Empty   string
	BarMax  int
}

// Section groups tables under a heading.
type Section struct {
	ID     string
	Title  string
	Tables []Table
}

// Stat is a headline number.
type Stat struct {
	Label    string
	Value    string
	Severity string
}

// View is the format-neutral content of a report.
type View struct {
	Title     string
	Generated string
	Period    string
	Duration  string
	Findings  []string
	Stats     []Stat
	SevStats  []Stat
	Sections  []Section
	Timeline  []Bucket
	TimeUnit  string
	TLMax     int
	MaxAlerts int
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format(timeFmt)
}

func fmtDuration(d time.Duration) string {
	d = d.Round(time.Second)
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	switch {
	case h >= 24:
		return fmt.Sprintf("%d日 %d時間 %d分", h/24, h%24, m)
	case h > 0:
		return fmt.Sprintf("%d時間 %d分", h, m)
	case m > 0:
		return fmt.Sprintf("%d分 %d秒", m, s)
	}
	return fmt.Sprintf("%d秒", s)
}

func num(n int) string {
	s := strconv.Itoa(n)
	if n < 1000 {
		return s
	}
	var b strings.Builder
	pre := len(s) % 3
	b.WriteString(s[:pre])
	for i := pre; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func countTable(title, keyHeader string, counts []Count, extraHeader string, empty string) Table {
	t := Table{Title: title, Empty: empty}
	t.Headers = []string{keyHeader, "件数"}
	if extraHeader != "" {
		t.Headers = []string{keyHeader, extraHeader, "件数"}
	}
	for _, c := range counts {
		row := []Cell{{Text: c.Key, Mono: true}}
		if extraHeader != "" {
			row = append(row, Cell{Text: c.Extra})
		}
		row = append(row, Cell{Text: num(c.N), Bar: c.N})
		t.Rows = append(t.Rows, row)
		t.BarMax = max(t.BarMax, c.N)
	}
	return t
}

// BuildView turns a report into renderable content. maxAlerts limits the
// alert detail table (0 = unlimited).
func BuildView(r *Report, maxAlerts int) *View {
	v := &View{
		Title:     "kotowatch 監視ログ解析レポート",
		Generated: fmtTime(r.Generated),
		Period:    fmtTime(r.Start) + " 〜 " + fmtTime(r.End),
		Timeline:  r.Timeline,
		MaxAlerts: maxAlerts,
	}
	if !r.Start.IsZero() {
		v.Duration = fmtDuration(r.End.Sub(r.Start))
	}
	switch r.TimelineUnit {
	case 0:
	case 24 * time.Hour:
		v.TimeUnit = "1日"
	default:
		if r.TimelineUnit >= time.Hour {
			v.TimeUnit = fmt.Sprintf("%d時間", int(r.TimelineUnit.Hours()))
		} else {
			v.TimeUnit = fmt.Sprintf("%d分", int(r.TimelineUnit.Minutes()))
		}
	}
	for _, b := range r.Timeline {
		v.TLMax = max(v.TLMax, b.Events, b.Alerts)
	}

	v.Stats = []Stat{
		{Label: "総イベント", Value: num(r.Events)},
		{Label: "プロセス起動", Value: num(r.EventTypes[model.EventProcess])},
		{Label: "ネットワーク", Value: num(r.EventTypes[model.EventNetwork])},
		{Label: "DNS", Value: num(r.EventTypes[model.EventDNS])},
		{Label: "ファイル操作", Value: num(r.EventTypes[model.EventFile])},
		{Label: "アラート", Value: num(r.Alerts)},
	}
	for _, s := range Severities {
		v.SevStats = append(v.SevStats, Stat{Label: s, Value: num(r.Severities[s]), Severity: s})
	}
	v.Findings = findings(r)

	// Alerts
	rules := Table{Title: "ルール別集計", Empty: "アラートはありません",
		Headers: []string{"重要度", "ルールID", "件数", "プロセス種類", "初回", "最終", "説明"}}
	for _, rs := range r.Rules {
		rules.Rows = append(rules.Rows, []Cell{
			{Text: rs.Severity, Severity: true}, {Text: rs.RuleID, Mono: true, NoWrap: true},
			{Text: num(rs.Count), Bar: rs.Count}, {Text: num(rs.Processes)},
			{Text: fmtTime(rs.First), NoWrap: true}, {Text: fmtTime(rs.Last), NoWrap: true}, {Text: rs.Description},
		})
		rules.BarMax = max(rules.BarMax, rs.Count)
	}
	detail := Table{Title: "アラート詳細", Empty: "アラートはありません",
		Note:    "同じルール・プロセス・対象のアラートは1行にまとめています。",
		Headers: []string{"重要度", "回数", "ルールID", "プロセス (親)", "ユーザー", "対象", "初回", "最終"}}
	groups := r.AlertGroups
	if maxAlerts > 0 && len(groups) > maxAlerts {
		detail.Note += fmt.Sprintf(" 全 %s 件中、重要度の高い順に %d 件を表示しています（-max-alerts で変更可）。", num(len(groups)), maxAlerts)
		groups = groups[:maxAlerts]
	}
	for _, g := range groups {
		proc := g.Process
		if g.Parent != "" {
			proc += " (" + g.Parent + ")"
		}
		detail.Rows = append(detail.Rows, []Cell{
			{Text: g.Severity, Severity: true}, {Text: num(g.Count)}, {Text: g.RuleID, Mono: true, NoWrap: true},
			{Text: proc, Mono: true}, {Text: g.User}, {Text: g.Target, Mono: true},
			{Text: fmtTime(g.First), NoWrap: true}, {Text: fmtTime(g.Last), NoWrap: true},
		})
	}
	v.Sections = append(v.Sections, Section{ID: "alerts", Title: "アラート", Tables: []Table{rules, detail}})

	// Processes
	rare := Table{Title: "1回だけ起動された実行ファイル", Empty: "該当なし",
		Note:    "普段見かけないプログラムの手がかりになります。",
		Headers: []string{"実行ファイル", "コマンドライン"}}
	for _, c := range r.RareProcesses {
		rare.Rows = append(rare.Rows, []Cell{{Text: c.Key, Mono: true}, {Text: c.Extra, Mono: true}})
	}
	v.Sections = append(v.Sections, Section{ID: "process", Title: "プロセス", Tables: []Table{
		countTable("起動回数の多いプロセス", "プロセス名", r.TopProcesses, "", "プロセス起動イベントなし"),
		countTable("親子関係（親 → 子）", "親 → 子", r.TopParentChild, "", "該当なし"),
		rare,
		countTable("実行ユーザー", "ユーザー", r.TopUsers, "", "ユーザー情報なし"),
	}})

	// Network
	v.Sections = append(v.Sections, Section{ID: "network", Title: "ネットワーク / DNS", Tables: []Table{
		countTable("外向き通信の多いプロセス", "プロセス名", r.TopNetProcesses, "", "外向き通信なし"),
		countTable("接続先（ループバック除く）", "接続先", r.TopDestinations, "区分 / ドメイン", "外向き通信なし"),
		countTable("外部からの着信", "ローカルポート ← 接続元", r.Inbound, "受けたプロセス", "着信なし"),
		countTable("名前解決・接続先ドメイン", "ドメイン", r.TopDomains, "", "ドメイン情報なし"),
	}})

	// Files
	v.Sections = append(v.Sections, Section{ID: "file", Title: "ファイル操作", Tables: []Table{
		countTable("操作種別", "操作", r.FileActions, "", "ファイル操作イベントなし"),
		countTable("操作の多いフォルダ", "フォルダ", r.TopFileDirs, "", "該当なし"),
		countTable("ファイル操作の多いプロセス", "プロセス名", r.TopFileProcs, "", "該当なし"),
		countTable("削除されたファイル", "パス", r.DeletedFiles, "", "削除なし"),
	}})

	// Sources
	src := Table{Title: "入力ファイル", Headers: []string{"パス", "形式", "行数", "レコード", "解析不能行"}}
	for _, s := range r.Sources {
		src.Rows = append(src.Rows, []Cell{{Text: s.Path, Mono: true}, {Text: s.Format},
			{Text: num(s.Lines)}, {Text: num(s.Records)}, {Text: num(s.Skipped)}})
	}
	sess := Table{Title: "監視セッション", Empty: "セッション情報なし",
		Headers: []string{"開始", "バージョン", "ホスト", "OS/Arch", "管理者", "収集エンジン", "ルール", "記録"}}
	for _, s := range r.Sessions {
		admin := "no"
		if s.Admin {
			admin = "yes"
		}
		rules := s.Config
		if s.RuleCount > 0 {
			rules = fmt.Sprintf("%s (%d)", s.Config, s.RuleCount)
		}
		sess.Rows = append(sess.Rows, []Cell{{Text: fmtTime(s.Start), NoWrap: true}, {Text: s.Version}, {Text: s.Host},
			{Text: s.OS + "/" + s.Arch}, {Text: admin}, {Text: s.Collector}, {Text: rules, Mono: true}, {Text: s.LogMode}})
	}
	v.Sections = append(v.Sections, Section{ID: "sources", Title: "入力と監視セッション", Tables: []Table{src, sess}})
	return v
}

func findings(r *Report) []string {
	var f []string
	if r.Events == 0 && r.Alerts == 0 {
		return []string{"対象期間にイベントもアラートもありません。ログファイルや -since / -until の指定を確認してください。"}
	}
	crit, high := r.Severities["CRITICAL"], r.Severities["HIGH"]
	switch {
	case crit+high > 0:
		f = append(f, fmt.Sprintf("重大度の高いアラートがあります（CRITICAL %s 件 / HIGH %s 件）。「アラート詳細」を優先して確認してください。", num(crit), num(high)))
	case r.Alerts > 0:
		f = append(f, fmt.Sprintf("アラートは %s 件で、すべて MEDIUM 以下です。", num(r.Alerts)))
	default:
		f = append(f, "期間中にアラートはありませんでした。")
	}
	if len(r.Rules) > 0 {
		var mostRule RuleStat
		for _, rs := range r.Rules {
			if rs.Count > mostRule.Count {
				mostRule = rs
			}
		}
		share := float64(mostRule.Count) * 100 / float64(r.Alerts)
		if share >= 50 && mostRule.Count >= 10 {
			f = append(f, fmt.Sprintf("アラートの %.0f%% がルール %s（%s 件）です。定常的な動作による誤検知なら除外条件の追加を検討してください。", share, mostRule.RuleID, num(mostRule.Count)))
		}
	}
	publicIn := 0
	for _, c := range r.Inbound {
		host := strings.SplitN(c.Key, " ← ", 2)
		if len(host) == 2 && addrScope(host[1]) == "public" {
			publicIn += c.N
		}
	}
	if publicIn > 0 {
		f = append(f, fmt.Sprintf("グローバルIPアドレスからの着信が %s 件あります。", num(publicIn)))
	}
	deleted := 0
	for _, c := range r.DeletedFiles {
		deleted += c.N
	}
	if deleted > 0 {
		f = append(f, fmt.Sprintf("監視フォルダでのファイル削除が %s 件あります（上位のみ集計）。", num(deleted)))
	}
	if r.AlertsOnly {
		f = append(f, "このログは --log-alerts-only で記録されているため、イベント件数はアラート対象のみです。")
	}
	if r.Killed > 0 {
		f = append(f, fmt.Sprintf("kill_process によりプロセスを強制終了したアラートが %s 件あります。", num(r.Killed)))
	}
	if r.Events <= r.Alerts {
		for _, s := range r.Sources {
			switch s.Format {
			case eventlog.FormatText:
				f = append(f, "テキスト出力を解析しています。-v なしで記録した出力には通常イベントが含まれないため、統計はアラート分のみです。")
			case eventlog.FormatAlertLog:
				f = append(f, "アラートログ（alert_actions.log_file）を解析しています。通常イベントは記録されないため、統計はアラート対象のイベントのみです。全イベントを集計するには kotowatch --log を使ってください。")
			default:
				continue
			}
			break
		}
	}
	return f
}
