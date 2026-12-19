package config

import (
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config represents the top-level YAML configuration for kotowatch.
type Config struct {
	AlertActions AlertActions `yaml:"alert_actions"`
	WatchPaths   []string     `yaml:"watch_paths"`
	Rules        []Rule       `yaml:"rules"`
}

// AlertActions defines global default actions executed when an alert is triggered.
type AlertActions struct {
	Cooldown      string `yaml:"cooldown,omitempty"`       // e.g. "10s" (default: 10s)
	DesktopNotify *bool  `yaml:"desktop_notify,omitempty"` // OS toast / desktop notification
	LogFile       string `yaml:"log_file,omitempty"`       // Path to JSONL alert log file
	WebhookURL    string `yaml:"webhook_url,omitempty"`    // Slack / Discord / Generic Webhook URL
	ExecCommand   string `yaml:"exec_command,omitempty"`   // Custom command / script to execute
}

// CooldownDuration parses Cooldown or returns a 10s default.
func (a AlertActions) CooldownDuration() time.Duration {
	if a.Cooldown == "" {
		return 10 * time.Second
	}
	if d, err := time.ParseDuration(a.Cooldown); err == nil && d >= 0 {
		return d
	}
	return 10 * time.Second
}

// RuleActions defines optional per-rule action overrides.
type RuleActions struct {
	DesktopNotify *bool  `yaml:"desktop_notify,omitempty"`
	WebhookURL    string `yaml:"webhook_url,omitempty"`
	ExecCommand   string `yaml:"exec_command,omitempty"`
	KillProcess   bool   `yaml:"kill_process,omitempty"`
}

// Rule defines a detection rule for process, network, dns, or file events.
type Rule struct {
	ID          string `yaml:"id"`
	Severity    string `yaml:"severity"`
	Description string `yaml:"description"`
	Type        string `yaml:"type"` // "process", "network", "dns", "file"

	// Process & Common matching criteria
	ProcessNames           []string `yaml:"process_names,omitempty"`
	ExcludeProcessNames    []string `yaml:"exclude_process_names,omitempty"`
	ParentNames            []string `yaml:"parent_names,omitempty"`
	ExePathContains        []string `yaml:"exe_path_contains,omitempty"`
	CommandContains        []string `yaml:"command_contains,omitempty"`
	CommandAll             []string `yaml:"command_all,omitempty"`
	ExcludeCommandContains []string `yaml:"exclude_command_contains,omitempty"`
	UsersContain           []string `yaml:"users_contain,omitempty"`

	// Network / DNS matching criteria
	Direction        string   `yaml:"direction,omitempty"` // "inbound", "outbound"
	LocalPorts       []uint16 `yaml:"local_ports,omitempty"`
	RemotePorts      []uint16 `yaml:"remote_ports,omitempty"`
	RemoteIPsContain []string `yaml:"remote_ips_contain,omitempty"`
	DomainsContain   []string `yaml:"domains_contain,omitempty"`

	// File matching criteria
	Actions             []string `yaml:"actions,omitempty"` // "CREATE", "WRITE", "DELETE", "RENAME"
	PathContains        []string `yaml:"path_contains,omitempty"`
	ExcludePathContains []string `yaml:"exclude_path_contains,omitempty"`
	Extensions          []string `yaml:"extensions,omitempty"` // e.g. [".exe", ".ps1", ".bat"]

	// Optional per-rule alert response actions
	OnAlert RuleActions `yaml:"on_alert,omitempty"`
}

// Load checks the file permission (Unix: must not be accessible by group/others),
// then reads and parses the YAML configuration file, expanding environment variables in watch_paths.
func Load(path string) (*Config, error) {
	if err := checkPermission(path); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}

	var expanded []string
	for _, p := range cfg.WatchPaths {
		ep := expandWindowsEnv(p)
		if ep != "" {
			expanded = append(expanded, ep)
		}
	}
	cfg.WatchPaths = expanded
	if cfg.AlertActions.LogFile != "" {
		cfg.AlertActions.LogFile = expandWindowsEnv(cfg.AlertActions.LogFile)
	}
	return &cfg, nil
}

// expandWindowsEnv expands ~, %VAR%, and $VAR style environment variables.
func expandWindowsEnv(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) || s == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if s == "~" {
				s = home
			} else {
				s = home + s[1:]
			}
		}
	}
	for {
		start := strings.IndexByte(s, '%')
		if start == -1 {
			break
		}
		end := strings.IndexByte(s[start+1:], '%')
		if end == -1 {
			break
		}
		end += start + 1
		key := s[start+1 : end]
		val := os.Getenv(key)
		s = s[:start] + val + s[end+1:]
	}
	return os.ExpandEnv(s)
}
