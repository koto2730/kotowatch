package model

import "time"

// EventType represents the category of monitored system activity.
type EventType string

const (
	EventProcess EventType = "PROC"
	EventNetwork EventType = "NET"
	EventDNS     EventType = "DNS"
	EventFile    EventType = "FILE"
)

// Event represents a normalized OS activity event across Process, Network, DNS, and File monitors.
type Event struct {
	Timestamp   time.Time `json:"timestamp"`
	Type        EventType `json:"type"`
	Action      string    `json:"action"` // e.g., "START", "CONNECT", "ACCEPT", "QUERY", "CREATE", "WRITE", "DELETE", "RENAME"
	PID         uint32    `json:"pid"`
	PPID        uint32    `json:"ppid"`
	ProcessName string    `json:"process_name"`
	ExePath     string    `json:"exe_path,omitempty"`
	CommandLine string    `json:"command_line,omitempty"`
	ParentName  string    `json:"parent_name,omitempty"`
	User        string    `json:"user,omitempty"`

	// Network / DNS fields
	LocalAddr  string `json:"local_addr,omitempty"`
	LocalPort  uint16 `json:"local_port,omitempty"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	RemotePort uint16 `json:"remote_port,omitempty"`
	Domain     string `json:"domain,omitempty"`
	Direction  string `json:"direction,omitempty"` // "outbound" or "inbound"

	// File fields
	FilePath string `json:"file_path,omitempty"`
}

// RuleActionOverrides holds optional per-rule action settings attached to an Alert.
type RuleActionOverrides struct {
	DesktopNotify *bool  `json:"desktop_notify,omitempty"`
	WebhookURL    string `json:"webhook_url,omitempty"`
	ExecCommand   string `json:"exec_command,omitempty"`
	KillProcess   bool   `json:"kill_process,omitempty"`
}

// Alert represents a security rule match on an Event.
type Alert struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"` // "LOW", "MEDIUM", "HIGH", "CRITICAL"
	Description string `json:"description"`
	Event       Event  `json:"event"`
	// Actions holds rule configuration (it may contain a webhook URL), so it is never
	// serialized into logs.
	Actions RuleActionOverrides `json:"-"`
}
