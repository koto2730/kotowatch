//go:build windows

package action

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

const createNoWindow = 0x08000000

func sendOSDesktopNotify(ctx context.Context, title, body string) error {
	safeTitle := escapePowerShellSingleQuoted(title)
	safeBody := escapePowerShellSingleQuoted(body)

	// Use Windows WinRT ToastNotificationManager.
	psScript := `
$ErrorActionPreference = 'SilentlyContinue'
$title = '` + safeTitle + `'
$body  = '` + safeBody + `'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$template = "<toast><visual><binding template='ToastGeneric'><text></text><text></text></binding></visual></toast>"
$xml.LoadXml($template)
$textNodes = $xml.GetElementsByTagName("text")
$textNodes.Item(0).AppendChild($xml.CreateTextNode($title)) | Out-Null
$textNodes.Item(1).AppendChild($xml.CreateTextNode($body)) | Out-Null
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("Windows PowerShell").Show($toast)
`
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", psScript)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNoWindow,
	}
	return cmd.Run()
}

// runOSCommand executes the configured script or command and appends (type, action, file_path) as positional arguments.
// Supports specifying script files directly (e.g. "script.ps1", "script.bat", "script.py") as well as full commands.
func runOSCommand(ctx context.Context, cmdStr string, extraArgs []string, env []string) error {
	tokens, err := windows.DecomposeCommandLine(strings.TrimSpace(cmdStr))
	if err != nil || len(tokens) == 0 {
		tokens = []string{strings.TrimSpace(cmdStr)}
	}

	first := tokens[0]
	ext := strings.ToLower(filepath.Ext(first))
	var cmd *exec.Cmd

	switch ext {
	case ".ps1":
		// Direct PowerShell script specification: exec_command: "script.ps1"
		psArgs := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", first}
		psArgs = append(psArgs, tokens[1:]...)
		psArgs = append(psArgs, extraArgs...)
		cmd = exec.CommandContext(ctx, "powershell.exe", psArgs...)

	case ".bat", ".cmd":
		// Direct Batch script specification: exec_command: "script.bat"
		batArgs := append([]string{"/C", first}, tokens[1:]...)
		batArgs = append(batArgs, extraArgs...)
		cmd = exec.CommandContext(ctx, "cmd.exe", batArgs...)

	case ".py":
		// Direct Python script specification: exec_command: "script.py"
		pyArgs := append([]string{first}, tokens[1:]...)
		pyArgs = append(pyArgs, extraArgs...)
		cmd = exec.CommandContext(ctx, "python.exe", pyArgs...)

	case ".vbs", ".js":
		// Direct WSH script specification: exec_command: "script.vbs"
		wshArgs := append([]string{"//Nologo", first}, tokens[1:]...)
		wshArgs = append(wshArgs, extraArgs...)
		cmd = exec.CommandContext(ctx, "cscript.exe", wshArgs...)

	default:
		baseLower := strings.ToLower(filepath.Base(first))
		if baseLower == "powershell.exe" || baseLower == "powershell" || baseLower == "pwsh.exe" || baseLower == "pwsh" {
			// Ensure -ExecutionPolicy Bypass is present so Windows doesn't block .ps1 scripts
			psArgs := ensureExecutionPolicyBypass(tokens[1:])
			psArgs = append(psArgs, extraArgs...)
			cmd = exec.CommandContext(ctx, first, psArgs...)
		} else if _, lookErr := exec.LookPath(first); lookErr == nil {
			allArgs := append(tokens[1:], extraArgs...)
			cmd = exec.CommandContext(ctx, first, allArgs...)
		} else {
			// Fallback for cmd.exe built-ins (e.g. echo)
			quoted := make([]string, 0, len(extraArgs))
			for _, a := range extraArgs {
				quoted = append(quoted, `"`+strings.ReplaceAll(a, `"`, `\"`)+`"`)
			}
			fullCmd := cmdStr + " " + strings.Join(quoted, " ")
			cmd = exec.CommandContext(ctx, "cmd.exe", "/C", fullCmd)
		}
	}

	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNoWindow,
	}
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

func ensureExecutionPolicyBypass(args []string) []string {
	for _, a := range args {
		lower := strings.ToLower(a)
		if lower == "-executionpolicy" || lower == "-ep" {
			return args
		}
	}
	return append([]string{"-ExecutionPolicy", "Bypass"}, args...)
}

func escapePowerShellSingleQuoted(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}
