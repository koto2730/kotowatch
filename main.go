package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"kotowatch/internal/action"
	"kotowatch/internal/collector"
	"kotowatch/internal/config"
	"kotowatch/internal/detector"
	"kotowatch/internal/eventlog"
	"kotowatch/internal/model"
	"kotowatch/internal/procstore"
)

const (
	appVersion     = "v0.2.0"
	defaultPIDFile = "kotowatch.pid"

	colorReset  = "\033[0m"
	colorRed    = "\033[31;1m"
	colorYellow = "\033[33;1m"
	colorCyan   = "\033[36m"
	colorGreen  = "\033[32m"
	colorGray   = "\033[90m"
)

func main() {
	configPath := flag.String("config", defaultConfigPath(), "監視ルール設定ファイル(YAML)のパス")
	watchAll := flag.Bool("watch-all", false, "通常イベント（全プロセス起動・通信・ファイル操作）もすべてリアルタイム表示する")
	flag.BoolVar(watchAll, "v", false, "--watch-all の短縮フラグ")
	silent := flag.Bool("silent", false, "サイレントモード（ターミナル出力を行わず、通知・ログ記録等のアクションのみ実行）")
	flag.BoolVar(silent, "s", false, "--silent の短縮フラグ")
	background := flag.Bool("background", false, "バックグラウンド（非表示ウィンドウ）で常駐起動する")
	flag.BoolVar(background, "b", false, "--background の短縮フラグ")
	stopDaemon := flag.Bool("stop", false, "バックグラウンドで稼働中の kotowatch を停止する")
	showVersion := flag.Bool("version", false, "バージョン情報を表示する")
	flag.BoolVar(showVersion, "V", false, "--version の短縮フラグ")
	duration := flag.Duration("duration", 0, "指定時間だけ実行して自動終了する（例: 15s, 0=無制限）")
	logPath := flag.String("log", "", "イベントとアラートを JSON Lines 形式でファイルへ追記保存する（kotoreport で解析可能）")
	logAlertsOnly := flag.Bool("log-alerts-only", false, "--log にアラートとその対象イベントだけを保存する（ログ容量を抑える）")
	elevate := flag.Bool("elevate", false, "管理者権限(Windows:UAC / macOS,Linux:sudo)へ昇格して起動する")
	daemonChild := flag.Bool("daemon-child", false, "内部用: バックグラウンド子プロセスフラグ")
	flag.Parse()

	enableANSI()

	if *showVersion {
		fmt.Printf("kotowatch %s (%s/%s)\n", appVersion, runtime.GOOS, runtime.GOARCH)
		return
	}

	if *stopDaemon {
		// --stop --elevate: 明示的に管理者権限へ昇格してから停止する
		if *elevate && !procstore.IsAdmin() {
			elevateForStop()
			return
		}
		pid, err := stopBackgroundProcess(defaultPIDFile)
		if err != nil && errors.Is(err, os.ErrPermission) && !procstore.IsAdmin() {
			// PIDファイルまたはプロセスが管理者権限 (--elevate) で作成されている場合は自動で昇格する
			fmt.Printf("%s[INFO] 管理者権限で起動された kotowatch のため、管理者権限へ昇格して停止します。%s\n", colorYellow, colorReset)
			elevateForStop()
			return
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s[ERROR] バックグラウンドプロセスの停止に失敗しました: %v%s\n", colorRed, err, colorReset)
			os.Exit(1)
		}
		fmt.Printf("%s[INFO] バックグラウンドの kotowatch (PID: %d) を停止しました。%s\n", colorGreen, pid, colorReset)
		return
	}

	if *elevate && !procstore.IsAdmin() {
		if err := relaunchAsAdmin(); err != nil {
			fmt.Fprintf(os.Stderr, "%s[ERROR] 管理者権限への昇格に失敗しました: %v%s\n", colorRed, err, colorReset)
			os.Exit(1)
		}
		fmt.Printf("%s[INFO] 管理者権限で kotowatch を起動しました。%s\n", colorGreen, colorReset)
		return
	}

	if *background && !*daemonChild {
		// Verify config before spawning background process
		if _, err := config.Load(*configPath); err != nil {
			fmt.Fprintf(os.Stderr, "%s[ERROR] 設定ファイル (%s) の読み込みに失敗しました: %v%s\n", colorRed, *configPath, err, colorReset)
			os.Exit(1)
		}
		pid, err := startBackgroundProcess(defaultPIDFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s[ERROR] バックグラウンド起動に失敗しました: %v%s\n", colorRed, err, colorReset)
			os.Exit(1)
		}
		fmt.Printf("%s[INFO] kotowatch %s をバックグラウンドで起動しました (PID: %d, PIDファイル: %s)%s\n",
			colorGreen, appVersion, pid, defaultPIDFile, colorReset)
		fmt.Printf("       停止するには `kotowatch --stop` を実行してください。\n")
		return
	}

	if *daemonChild {
		*silent = true
		defer func() {
			_ = os.Remove(defaultPIDFile)
		}()
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		if !*silent {
			fmt.Fprintf(os.Stderr, "%s[ERROR] 設定ファイル (%s) の読み込みに失敗しました: %v%s\n", colorRed, *configPath, err, colorReset)
		}
		os.Exit(1)
	}

	// Ensure log_file defaults to kotowatch_alerts.jsonl in silent mode if nothing was set
	if *silent && cfg.AlertActions.LogFile == "" {
		cfg.AlertActions.LogFile = "kotowatch_alerts.jsonl"
	}

	store := procstore.NewStore()
	det := detector.New(cfg.Rules)
	disp := action.NewDispatcher(cfg.AlertActions, *silent)
	col := collector.New(store, cfg.WatchPaths)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if *duration > 0 {
		var timeCancel context.CancelFunc
		ctx, timeCancel = context.WithTimeout(ctx, *duration)
		defer timeCancel()
	}

	events := make(chan model.Event, 1024)
	if err := col.Start(ctx, events); err != nil {
		if !*silent {
			fmt.Fprintf(os.Stderr, "%s[ERROR] コレクターの起動に失敗しました: %v%s\n", colorRed, err, colorReset)
		}
		os.Exit(1)
	}

	var logger *eventlog.Writer
	var flushTick <-chan time.Time
	var ownLogPath string // kotowatch's own writes to the log must not be reported as file events
	if *logPath != "" {
		logger, err = eventlog.Open(*logPath)
		if err != nil {
			if !*silent {
				fmt.Fprintf(os.Stderr, "%s[ERROR] ログファイル (%s) を開けませんでした: %v%s\n", colorRed, *logPath, err, colorReset)
			}
			os.Exit(1)
		}
		defer logger.Close()
		ownLogPath, _ = filepath.Abs(*logPath)
		host, _ := os.Hostname()
		mode := "all"
		if *logAlertsOnly {
			mode = "alerts"
		}
		logger.WriteSession(eventlog.Session{
			Start: time.Now(), Host: host, OS: runtime.GOOS, Arch: runtime.GOARCH,
			Collector: col.Mode(), Admin: procstore.IsAdmin(), Config: *configPath,
			RuleCount: len(cfg.Rules), LogMode: mode, Version: appVersion,
		})
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		flushTick = ticker.C
	}

	if !*silent {
		printBanner(*configPath, cfg, col.Mode(), disp.Summary(), *watchAll, *logPath)
	}

	for {
		select {
		case <-ctx.Done():
			disp.Wait()
			if !*silent {
				fmt.Printf("\n%s[INFO] kotowatch を終了しました。%s\n", colorGreen, colorReset)
			}
			return
		case <-flushTick:
			if err := logger.Flush(); err != nil && !*silent {
				fmt.Fprintf(os.Stderr, "%s[WARN] ログの書き込みに失敗しました: %v%s\n", colorYellow, err, colorReset)
			}
		case ev := <-events:
			if ownLogPath != "" && ev.Type == model.EventFile && strings.EqualFold(ev.FilePath, ownLogPath) {
				continue
			}
			alerts := det.Evaluate(ev)
			if logger != nil {
				if !*logAlertsOnly || len(alerts) > 0 {
					logger.WriteEvent(ev)
				}
				for _, a := range alerts {
					logger.WriteAlert(a)
				}
			}
			if len(alerts) > 0 {
				for _, a := range alerts {
					disp.Handle(a)
					if !*silent {
						printAlert(a)
					}
				}
			} else if *watchAll && !*silent {
				printEvent(ev)
			}
		}
	}
}

func buildDaemonChildArgs(args []string) []string {
	var out []string
	hasSilent := false
	for _, a := range args {
		switch a {
		case "--background", "-background", "-b":
			continue
		case "--silent", "-silent", "-s":
			hasSilent = true
			out = append(out, a)
		default:
			out = append(out, a)
		}
	}
	if !hasSilent {
		out = append(out, "--silent")
	}
	out = append(out, "--daemon-child")
	return out
}

func printBanner(cfgPath string, cfg *config.Config, mode string, actionSummary string, watchAll bool, logPath string) {
	adminStatus := fmt.Sprintf("%sTRUE (システム全体監視有効)%s", colorGreen, colorReset)
	if !procstore.IsAdmin() {
		hint := "管理者ターミナルで実行または --elevate を付与"
		if runtime.GOOS != "windows" {
			hint = "sudo ./kotowatch または --elevate を付与"
		}
		adminStatus = fmt.Sprintf("%sFALSE (ユーザーモード監視 / フル機能を使うには %s)%s", colorYellow, hint, colorReset)
	}

	modeDisplay := "アラート検知のみ（通常イベントもすべて見るには -v / 画面非表示は -s または -b）"
	if watchAll {
		modeDisplay = "全イベントリアルタイム観察モード (-v / --watch-all) + アラート検知"
	}

	fmt.Println("================================================================================")
	fmt.Printf("  %skotowatch %s%s - Real-Time Process, Network & File Security Monitor (%s/%s)\n",
		colorCyan, appVersion, colorReset, runtime.GOOS, runtime.GOARCH)
	fmt.Println("================================================================================")
	fmt.Printf("  管理者権限 : %s\n", adminStatus)
	fmt.Printf("  収集エンジン: %s\n", mode)
	fmt.Printf("  表示モード : %s\n", modeDisplay)
	fmt.Printf("  アクション : %s\n", actionSummary)
	fmt.Printf("  ルール定義 : %s (%d ルール読込済)\n", cfgPath, len(cfg.Rules))
	fmt.Printf("  監視フォルダ: %s\n", strings.Join(cfg.WatchPaths, ", "))
	if logPath != "" {
		fmt.Printf("  ログ保存先 : %s (JSON Lines / kotoreport で解析できます)\n", logPath)
	}
	fmt.Println("================================================================================")
	fmt.Println("  Ctrl+C で終了します。監視を開始しました...")
	fmt.Println()
}

func printEvent(ev model.Event) {
	ts := ev.Timestamp.Format("15:04:05.000")
	switch ev.Type {
	case model.EventProcess:
		cmd := ev.CommandLine
		if cmd == "" {
			cmd = ev.ExePath
		}
		parentInfo := ""
		if ev.ParentName != "" {
			parentInfo = fmt.Sprintf(" (Parent: %s:%d)", ev.ParentName, ev.PPID)
		}
		fmt.Printf("%s[%s] [PROC] PID:%-6d %-20s%s | Cmd: %s\n",
			colorGray, ts, ev.PID, ev.ProcessName, parentInfo, cmd+colorReset)

	case model.EventNetwork:
		domainInfo := ""
		if ev.Domain != "" {
			domainInfo = fmt.Sprintf(" (%s)", ev.Domain)
		}
		fmt.Printf("%s[%s] [NET ] PID:%-6d %-20s | %s %s:%d -> %s:%d%s%s\n",
			colorCyan, ts, ev.PID, ev.ProcessName, ev.Action,
			ev.LocalAddr, ev.LocalPort, ev.RemoteAddr, ev.RemotePort, domainInfo, colorReset)

	case model.EventDNS:
		fmt.Printf("%s[%s] [DNS ] PID:%-6d %-20s | QUERY %s -> %s%s\n",
			colorCyan, ts, ev.PID, ev.ProcessName, ev.Domain, ev.RemoteAddr, colorReset)

	case model.EventFile:
		fmt.Printf("%s[%s] [FILE] PID:%-6d %-20s | %-6s %s%s\n",
			colorYellow, ts, ev.PID, ev.ProcessName, ev.Action, ev.FilePath, colorReset)
	}
}

func printAlert(a model.Alert) {
	ev := a.Event
	ts := ev.Timestamp.Format("2006-01-02 15:04:05.000")

	sevColor := colorYellow
	if a.Severity == "HIGH" || a.Severity == "CRITICAL" {
		sevColor = colorRed
	}

	fmt.Printf("\n%s[ALERT] %s | Severity: %s | Rule: %s%s\n", sevColor, ts, a.Severity, a.RuleID, colorReset)
	fmt.Printf("  Message : %s\n", a.Description)
	if ev.PID != 0 || ev.ProcessName != "" {
		parentStr := fmt.Sprintf("PPID: %d", ev.PPID)
		if ev.ParentName != "" {
			parentStr = fmt.Sprintf("Parent: %s (%d)", ev.ParentName, ev.PPID)
		}
		fmt.Printf("  Process : %s (PID: %d / %s)\n", ev.ProcessName, ev.PID, parentStr)
	}
	if ev.User != "" {
		fmt.Printf("  User    : %s\n", ev.User)
	}
	if ev.CommandLine != "" {
		fmt.Printf("  Command : %s\n", ev.CommandLine)
	} else if ev.ExePath != "" {
		fmt.Printf("  ExePath : %s\n", ev.ExePath)
	}

	switch ev.Type {
	case model.EventNetwork:
		domainStr := ""
		if ev.Domain != "" {
			domainStr = fmt.Sprintf(" (Domain: %s)", ev.Domain)
		}
		fmt.Printf("  Network : [%s] %s:%d -> %s:%d%s\n",
			strings.ToUpper(ev.Direction), ev.LocalAddr, ev.LocalPort, ev.RemoteAddr, ev.RemotePort, domainStr)
	case model.EventDNS:
		fmt.Printf("  DNS     : %s (Resolved: %s)\n", ev.Domain, ev.RemoteAddr)
	case model.EventFile:
		fmt.Printf("  File    : [%s] %s\n", ev.Action, ev.FilePath)
	}
	fmt.Println()
}

// elevateForStop re-runs the current command line (including --stop) with
// administrator privileges. On macOS/Linux it replaces the current process
// via sudo; on Windows it opens a UAC prompt.
func elevateForStop() {
	if err := relaunchAsAdmin(); err != nil {
		fmt.Fprintf(os.Stderr, "%s[ERROR] 管理者権限への昇格に失敗しました: %v%s\n", colorRed, err, colorReset)
		os.Exit(1)
	}
	fmt.Printf("%s[INFO] 管理者権限で停止処理を実行しました。%s\n", colorGreen, colorReset)
}
