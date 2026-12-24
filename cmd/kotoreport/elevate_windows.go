//go:build windows

package main

import (
	"errors"
	"os"
)

// On Windows a UAC relaunch would open a separate console and lose the output,
// and logs inherit the ACL of their folder, so elevation is rarely needed.
func elevate() error {
	return errors.New("-elevate は macOS / Linux 専用です。Windows では管理者ターミナルから実行してください")
}

func dropPrivileges() error { return nil }

func ownByCurrentUser(*os.File) error { return nil }
