package action

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"kotowatch/internal/config"
	"kotowatch/internal/model"
)

// Dispatcher executes configured actions (log file, desktop notification, webhook, custom command, process kill) on alerts.
type Dispatcher struct {
	cfg           config.AlertActions
	cooldown      time.Duration
	forceDesktop  bool
	selfPID       uint32
	mu            sync.Mutex
	lastTriggered map[string]time.Time
	logMu         sync.Mutex
	wg            sync.WaitGroup
	httpClient    *http.Client
}

// NewDispatcher creates an action Dispatcher. If forceDesktop is true (e.g., --silent / --background),
// desktop_notify is enabled automatically unless explicitly set to false in the YAML config.
func NewDispatcher(cfg config.AlertActions, forceDesktop bool) *Dispatcher {
	return &Dispatcher{
		cfg:           cfg,
		cooldown:      cfg.CooldownDuration(),
		forceDesktop:  forceDesktop,
		selfPID:       uint32(os.Getpid()),
		lastTriggered: make(map[string]time.Time),
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
		},
	}
}

// Summary returns a human-readable summary of enabled default actions for the startup banner.
func (d *Dispatcher) Summary() string {
	var parts []string
	if d.isDesktopNotifyEnabled(nil) {
		parts = append(parts, "DesktopNotify:ON")
	} else {
		parts = append(parts, "DesktopNotify:OFF")
	}
	if d.cfg.LogFile != "" {
		parts = append(parts, fmt.Sprintf("LogFile:%s", d.cfg.LogFile))
	} else {
		parts = append(parts, "LogFile:OFF")
	}
	if d.cfg.WebhookURL != "" {
		parts = append(parts, "Webhook:ON")
	}
	if d.cfg.ExecCommand != "" {
		parts = append(parts, "ExecCmd:ON")
	}
	parts = append(parts, fmt.Sprintf("Cooldown:%s", d.cooldown))
	return strings.Join(parts, ", ")
}

// Handle processes an Alert, executing synchronous audit logging / optional process termination
// and asynchronous notifications (throttled by cooldown).
func (d *Dispatcher) Handle(a model.Alert) {
	killed := false
	if a.Actions.KillProcess && a.Event.PID > 4 && a.Event.PID != d.selfPID {
		if proc, err := os.FindProcess(int(a.Event.PID)); err == nil {
			if err := proc.Kill(); err == nil {
				killed = true
			}
		}
	}

	// 1. Always write to log_file if configured (audit log should not drop entries).
	if d.cfg.LogFile != "" {
		d.writeLogEntry(a, killed)
	}

	// 2. Check cooldown for notifications, webhooks, and external commands.
	if !d.allowTrigger(a) {
		return
	}

	// 3. Desktop notification
	if d.isDesktopNotifyEnabled(a.Actions.DesktopNotify) {
		d.wg.Add(1)
		go func(alert model.Alert) {
			defer d.wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			title := fmt.Sprintf("kotowatch [%s] %s", alert.Severity, alert.RuleID)
			body := formatShortNotificationBody(alert)
			_ = sendOSDesktopNotify(ctx, title, body)
		}(a)
	}

	// 4. Webhook notification
	webhookURL := strings.TrimSpace(a.Actions.WebhookURL)
	if webhookURL == "" {
		webhookURL = strings.TrimSpace(d.cfg.WebhookURL)
	}
	if webhookURL != "" {
		d.wg.Add(1)
		go func(url string, alert model.Alert, k bool) {
			defer d.wg.Done()
			d.sendWebhook(url, alert, k)
		}(webhookURL, a, killed)
	}

	// 5. Custom command execution (passes type, action, file_path as positional arguments $1, $2, $3)
	execCmd := strings.TrimSpace(a.Actions.ExecCommand)
	if execCmd == "" {
		execCmd = strings.TrimSpace(d.cfg.ExecCommand)
	}
	if execCmd != "" {
		d.wg.Add(1)
		go func(cmdStr string, alert model.Alert) {
			defer d.wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			args := extractExecArgs(alert.Event)
			err := runOSCommand(ctx, cmdStr, args, buildAlertEnv(alert))
			if !d.forceDesktop {
				if err != nil {
					fmt.Fprintf(os.Stderr, "\033[33;1m[WARN] exec_command の実行に失敗しました (%s %s): %v\033[0m\n",
						cmdStr, strings.Join(args, " "), err)
				} else {
					fmt.Printf("\033[32m[INFO] exec_command の実行に成功しました: %s (args: %s)\033[0m\n",
						cmdStr, strings.Join(args, ", "))
				}
			}
		}(execCmd, a)
	}
}

// Wait blocks until all in-flight asynchronous alert actions (exec_command, webhook, desktop_notify) finish.
func (d *Dispatcher) Wait() {
	d.wg.Wait()
}

func extractExecArgs(ev model.Event) []string {
	filePath := ev.FilePath
	if filePath == "" {
		filePath = ev.ExePath
	}
	if filePath == "" {
		filePath = ev.ProcessName
	}
	return []string{string(ev.Type), ev.Action, filePath}
}

func (d *Dispatcher) isDesktopNotifyEnabled(ruleOverride *bool) bool {
	if ruleOverride != nil {
		return *ruleOverride
	}
	if d.cfg.DesktopNotify != nil {
		return *d.cfg.DesktopNotify
	}
	return d.forceDesktop
}

func (d *Dispatcher) allowTrigger(a model.Alert) bool {
	if d.cooldown <= 0 {
		return true
	}
	key := fmt.Sprintf("%s:%d:%s", a.RuleID, a.Event.PID, a.Event.ProcessName)
	now := time.Now()

	d.mu.Lock()
	defer d.mu.Unlock()
	if last, ok := d.lastTriggered[key]; ok && now.Sub(last) < d.cooldown {
		return false
	}
	d.lastTriggered[key] = now
	return true
}

type logRecord struct {
	Timestamp   string      `json:"timestamp"`
	RuleID      string      `json:"rule_id"`
	Severity    string      `json:"severity"`
	Description string      `json:"description"`
	Killed      bool        `json:"killed,omitempty"`
	Event       model.Event `json:"event"`
}

func (d *Dispatcher) writeLogEntry(a model.Alert, killed bool) {
	rec := logRecord{
		Timestamp:   a.Event.Timestamp.Format(time.RFC3339Nano),
		RuleID:      a.RuleID,
		Severity:    a.Severity,
		Description: a.Description,
		Killed:      killed,
		Event:       a.Event,
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return
	}
	data = append(data, '\n')

	d.logMu.Lock()
	defer d.logMu.Unlock()
	f, err := os.OpenFile(d.cfg.LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(data)
}

func (d *Dispatcher) sendWebhook(url string, a model.Alert, killed bool) {
	formatted := formatWebhookMessage(a, killed)
	lowerURL := strings.ToLower(url)

	var payload any
	switch {
	case strings.Contains(lowerURL, "hooks.slack.com"):
		payload = map[string]string{
			"text": formatted,
		}
	case strings.Contains(lowerURL, "discord.com/api/webhooks") || strings.Contains(lowerURL, "discordapp.com/api/webhooks"):
		payload = map[string]string{
			"content": formatted,
		}
	default:
		payload = map[string]any{
			"text":        formatted,
			"content":     formatted,
			"timestamp":   a.Event.Timestamp.Format(time.RFC3339),
			"rule_id":     a.RuleID,
			"severity":    a.Severity,
			"description": a.Description,
			"killed":      killed,
			"event":       a.Event,
		}
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.httpClient.Do(req)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}

func formatShortNotificationBody(a model.Alert) string {
	ev := a.Event
	var sb strings.Builder
	sb.WriteString(a.Description)
	if ev.ProcessName != "" {
		sb.WriteString(fmt.Sprintf("\nProcess: %s (PID:%d)", ev.ProcessName, ev.PID))
	}
	switch ev.Type {
	case model.EventProcess:
		if ev.CommandLine != "" {
			cmd := ev.CommandLine
			if len(cmd) > 120 {
				cmd = cmd[:120] + "..."
			}
			sb.WriteString(fmt.Sprintf("\nCmd: %s", cmd))
		}
	case model.EventNetwork, model.EventDNS:
		target := fmt.Sprintf("%s:%d", ev.RemoteAddr, ev.RemotePort)
		if ev.Domain != "" {
			target += fmt.Sprintf(" (%s)", ev.Domain)
		}
		sb.WriteString(fmt.Sprintf("\nNet: %s", target))
	case model.EventFile:
		sb.WriteString(fmt.Sprintf("\nFile: [%s] %s", ev.Action, ev.FilePath))
	}
	return sb.String()
}

func formatWebhookMessage(a model.Alert, killed bool) string {
	ev := a.Event
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("🚨 **[kotowatch ALERT]** `%s` | Rule: `%s`\n", a.Severity, a.RuleID))
	sb.WriteString(fmt.Sprintf("- **Message**: %s\n", a.Description))
	if ev.ProcessName != "" || ev.PID != 0 {
		sb.WriteString(fmt.Sprintf("- **Process**: `%s` (PID: `%d`, PPID: `%d` `%s`)\n", ev.ProcessName, ev.PID, ev.PPID, ev.ParentName))
	}
	if ev.User != "" {
		sb.WriteString(fmt.Sprintf("- **User**: `%s`\n", ev.User))
	}
	if ev.CommandLine != "" {
		sb.WriteString(fmt.Sprintf("- **Command**: `%s`\n", ev.CommandLine))
	}
	if ev.RemoteAddr != "" {
		sb.WriteString(fmt.Sprintf("- **Network**: `[%s] %s:%d -> %s:%d` %s\n",
			strings.ToUpper(ev.Direction), ev.LocalAddr, ev.LocalPort, ev.RemoteAddr, ev.RemotePort, ev.Domain))
	}
	if ev.FilePath != "" {
		sb.WriteString(fmt.Sprintf("- **File**: `[%s] %s`\n", ev.Action, ev.FilePath))
	}
	if killed {
		sb.WriteString("- **Action Taken**: Process terminated (`kill_process: true`)\n")
	}
	return sb.String()
}

func buildAlertEnv(a model.Alert) []string {
	ev := a.Event
	env := os.Environ()
	env = append(env,
		fmt.Sprintf("KOTOWATCH_RULE_ID=%s", a.RuleID),
		fmt.Sprintf("KOTOWATCH_SEVERITY=%s", a.Severity),
		fmt.Sprintf("KOTOWATCH_DESCRIPTION=%s", a.Description),
		fmt.Sprintf("KOTOWATCH_EVENT_TYPE=%s", ev.Type),
		fmt.Sprintf("KOTOWATCH_ACTION=%s", ev.Action),
		fmt.Sprintf("KOTOWATCH_PID=%d", ev.PID),
		fmt.Sprintf("KOTOWATCH_PPID=%d", ev.PPID),
		fmt.Sprintf("KOTOWATCH_PROCESS=%s", ev.ProcessName),
		fmt.Sprintf("KOTOWATCH_PARENT=%s", ev.ParentName),
		fmt.Sprintf("KOTOWATCH_USER=%s", ev.User),
		fmt.Sprintf("KOTOWATCH_CMD=%s", ev.CommandLine),
		fmt.Sprintf("KOTOWATCH_REMOTE_ADDR=%s", ev.RemoteAddr),
		fmt.Sprintf("KOTOWATCH_REMOTE_PORT=%d", ev.RemotePort),
		fmt.Sprintf("KOTOWATCH_DOMAIN=%s", ev.Domain),
		fmt.Sprintf("KOTOWATCH_FILE_PATH=%s", ev.FilePath),
	)
	return env
}
