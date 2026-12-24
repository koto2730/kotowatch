// Command kotoreport analyzes kotowatch logs and produces a summary report.
//
//	kotoreport [flags] <logfile>...
//
// It reads the JSON Lines log written by "kotowatch --log", and also redirected
// terminal output of kotowatch (e.g. "kotowatch -v > watch.txt").
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"kotowatch/internal/eventlog"
	"kotowatch/internal/report"
	"kotowatch/internal/secfile"
)

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `kotoreport - kotowatch ログ解析レポート

使い方:
  kotoreport [オプション] <ログファイル>...

  ログファイルには "kotowatch --log <file>" の JSON Lines ログ、または
  kotowatch のターミナル出力をリダイレクトしたテキスト（kotowatch -v > out.txt）を指定できます。
  複数ファイル・ワイルドカード（例: logs/*.jsonl）も指定できます。

例:
  kotoreport kotowatch.jsonl                       # ターミナルに概要を表示
  kotoreport -o report.html kotowatch.jsonl        # HTMLレポートを作成
  kotoreport -format md -o report.md logs/*.jsonl  # Markdownで出力
  kotoreport -since "2026-12-01" -min-severity HIGH -o r.html kotowatch.jsonl
  kotoreport -elevate -o report.html kotowatch.jsonl  # root所有のログを読む（macOS / Linux）

オプション:
`)
		flag.PrintDefaults()
	}
	out := flag.String("o", "", "出力ファイル（省略時は標準出力）")
	format := flag.String("format", "", "出力形式: text / md / html（省略時は -o の拡張子から判定、なければ text）")
	since := flag.String("since", "", "この日時以降のみ集計（例: 2026-12-01, \"2026-12-01 09:00\", 24h = 直近24時間）")
	until := flag.String("until", "", "この日時以前のみ集計（形式は -since と同じ）")
	minSev := flag.String("min-severity", "", "この重要度以上のアラートのみ集計: LOW / MEDIUM / HIGH / CRITICAL")
	topN := flag.Int("top", 15, "ランキング表の表示件数")
	maxAlerts := flag.Int("max-alerts", 200, "アラート詳細の最大表示件数（0 = 無制限）")
	elevated := flag.Bool("elevate", false, "sudo で昇格して root 所有のログを読み込む（macOS / Linux）。-o のファイルは実行ユーザーの所有で作成")
	flag.Parse()

	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}

	now := time.Now()
	opt := report.Options{TopN: *topN}
	var err error
	if opt.Since, err = parseWhen(*since, now, false); err != nil {
		fail("-since: %v", err)
	}
	if opt.Until, err = parseWhen(*until, now, true); err != nil {
		fail("-until: %v", err)
	}
	if *minSev != "" {
		opt.MinSeverity = strings.ToUpper(*minSev)
		if report.SeverityRank(opt.MinSeverity) == 0 {
			fail("-min-severity は LOW / MEDIUM / HIGH / CRITICAL のいずれかを指定してください")
		}
	}

	fmtName := strings.ToLower(*format)
	if fmtName == "" {
		switch strings.ToLower(filepath.Ext(*out)) {
		case ".html", ".htm":
			fmtName = "html"
		case ".md", ".markdown":
			fmtName = "md"
		default:
			fmtName = "text"
		}
	}
	var render func(io.Writer, *report.View) error
	switch fmtName {
	case "text", "txt":
		render = report.RenderText
	case "md", "markdown":
		render = report.RenderMarkdown
	case "html":
		render = report.RenderHTML
	default:
		fail("-format は text / md / html のいずれかを指定してください")
	}

	// Elevate before expanding wildcards: the log directory may be root-only too.
	if *elevated {
		if err := elevate(); err != nil {
			fail("管理者権限への昇格に失敗しました: %v", err)
		}
	}

	files, err := expandArgs(flag.Args())
	if err != nil {
		fail("%v", err)
	}

	an := report.NewAnalyzer(opt)
	for _, f := range files {
		st, err := eventlog.ReadFile(f, an.Add)
		if err != nil {
			if errors.Is(err, os.ErrPermission) && !*elevated && runtime.GOOS != "windows" {
				fail("%s の読み込みに失敗しました: %v\n        root 所有のログは -elevate を付けると読み込めます", f, err)
			}
			fail("%s の読み込みに失敗しました: %v", f, err)
		}
		an.AddSource(st)
		fmt.Fprintf(os.Stderr, "[INFO] %s: %s形式 %d 行 / %d レコード", f, st.Format, st.Lines, st.Records)
		if st.Skipped > 0 {
			fmt.Fprintf(os.Stderr, "（解析できない行 %d）", st.Skipped)
		}
		fmt.Fprintln(os.Stderr)
	}

	// Root is needed only to read the logs; write the report as the invoking user.
	if *elevated {
		if err := dropPrivileges(); err != nil {
			fail("元のユーザー権限に戻せませんでした: %v", err)
		}
	}

	view := report.BuildView(an.Result(), *maxAlerts)

	var w io.Writer = os.Stdout
	var f *os.File
	if *out != "" {
		if f, err = secfile.Create(*out); err != nil {
			fail("%v", err)
		}
		if *elevated {
			if err := ownByCurrentUser(f); err != nil {
				fail("%s の所有者を設定できませんでした: %v", *out, err)
			}
		}
		w = f
	}
	bw := bufio.NewWriter(w)
	if err := render(bw, view); err != nil {
		fail("レポートの出力に失敗しました: %v", err)
	}
	if err := bw.Flush(); err != nil {
		fail("%v", err)
	}
	if f != nil {
		if err := f.Close(); err != nil {
			fail("%v", err)
		}
		fmt.Fprintf(os.Stderr, "[INFO] レポートを作成しました: %s\n", *out)
	}
}

// expandArgs expands wildcards itself, since the Windows shell does not.
func expandArgs(args []string) ([]string, error) {
	var files []string
	for _, a := range args {
		if !strings.ContainsAny(a, "*?[") {
			files = append(files, a)
			continue
		}
		m, err := filepath.Glob(a)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", a, err)
		}
		if len(m) == 0 {
			return nil, fmt.Errorf("%s に一致するファイルがありません", a)
		}
		sort.Strings(m)
		files = append(files, m...)
	}
	return files, nil
}

// parseWhen accepts an absolute local date/time, or a duration meaning "that long ago".
// A date-only upper bound covers the whole day.
func parseWhen(s string, now time.Time, upper bool) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		return now.Add(-d), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02T15:04:05", "2006-01-02T15:04"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t, nil
		}
	}
	if t, err := time.ParseInLocation("2006-01-02", s, time.Local); err == nil {
		if upper {
			t = t.AddDate(0, 0, 1).Add(-time.Nanosecond)
		}
		return t, nil
	}
	return time.Time{}, fmt.Errorf("日時を解釈できません: %q（例: 2026-12-01, \"2026-12-01 09:00\", 24h）", s)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[ERROR] "+format+"\n", args...)
	os.Exit(1)
}
