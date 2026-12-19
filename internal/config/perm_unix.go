//go:build !windows

package config

import (
	"fmt"
	"os"
)

// checkPermission refuses a config file that group or others can access.
// rules.yaml can define exec_command, so a file writable by other users
// would let them run arbitrary commands with kotowatch's privileges.
func checkPermission(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("パーミッションが %04o です。所有者以外がアクセスできる設定ファイルは使用できません（`chmod 600 %s` を実行してください）", perm, path)
	}
	return nil
}
