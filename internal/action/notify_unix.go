//go:build darwin || linux

package action

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func sendOSDesktopNotify(ctx context.Context, title, body string) error {
	if runtime.GOOS == "darwin" {
		safeTitle := escapeAppleScriptString(title)
		safeBody := escapeAppleScriptString(body)
		script := fmt.Sprintf(`display notification "%s" with title "%s"`, safeBody, safeTitle)
		return exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script).Run()
	}

	// Linux: use notify-send if available
	if path, err := exec.LookPath("notify-send"); err == nil {
		return exec.CommandContext(ctx, path, "-u", "critical", title, body).Run()
	}
	return nil
}

// runOSCommand executes the configured command/script and appends (type, action, file_path) as positional arguments ($1, $2, $3).
// Supports specifying script files directly (e.g. "./alert.sh", "alert.py") even without +x permission.
func runOSCommand(ctx context.Context, cmdStr string, extraArgs []string, env []string) error {
	trimmed := strings.TrimSpace(cmdStr)
	fields := strings.Fields(trimmed)
	var cmd *exec.Cmd

	if len(fields) == 1 {
		ext := strings.ToLower(filepath.Ext(fields[0]))
		switch ext {
		case ".sh":
			cmd = exec.CommandContext(ctx, "/bin/sh", append([]string{fields[0]}, extraArgs...)...)
		case ".bash":
			cmd = exec.CommandContext(ctx, "/bin/bash", append([]string{fields[0]}, extraArgs...)...)
		case ".zsh":
			cmd = exec.CommandContext(ctx, "/bin/zsh", append([]string{fields[0]}, extraArgs...)...)
		case ".py":
			cmd = exec.CommandContext(ctx, "python3", append([]string{fields[0]}, extraArgs...)...)
		}
	}

	if cmd == nil {
		shArgs := make([]string, 0, 3+len(extraArgs))
		shArgs = append(shArgs, "-c", trimmed+` "$@"`, "kotowatch")
		shArgs = append(shArgs, extraArgs...)
		cmd = exec.CommandContext(ctx, "/bin/sh", shArgs...)
	}

	cmd.Env = env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return fmt.Errorf("%w (%s)", err, errMsg)
		}
		return err
	}
	return nil
}

func escapeAppleScriptString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", " / ")
	return s
}
