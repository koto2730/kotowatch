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
	Timestamp   time.Time `json:"ts"`
	Type        EventType `json:"type"`
	Action      string    `json:"action,omitempty"` // e.g., "START", "CONNECT", "ACCEPT", "QUERY", "CREATE", "WRITE", "DELETE", "RENAME"
	PID         uint32    `json:"pid,omitempty"`
	PPID        uint32    `json:"ppid,omitempty"`
	ProcessName string    `json:"process,omitempty"`
	ExePath     string    `json:"exe,omitempty"`
	CommandLine string    `json:"cmd,omitempty"`
	ParentName  string    `json:"parent,omitempty"`
	User        string    `json:"user,omitempty"`

	// Network / DNS fields
	LocalAddr  string `json:"laddr,omitempty"`
	LocalPort  uint16 `json:"lport,omitempty"`
	RemoteAddr string `json:"raddr,omitempty"`
	RemotePort uint16 `json:"rport,omitempty"`
	Domain     string `json:"domain,omitempty"`
	Direction  string `json:"direction,omitempty"` // "outbound" or "inbound"

	// File fields
	FilePath string `json:"path,omitempty"`
}

// Alert represents a security rule match on an Event.
type Alert struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"` // "LOW", "MEDIUM", "HIGH", "CRITICAL"
	Description string `json:"description,omitempty"`
	Event       Event  `json:"event"`
}
