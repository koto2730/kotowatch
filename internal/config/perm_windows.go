//go:build windows

package config

// checkPermission is a no-op on Windows: Unix permission bits do not apply
// (access is controlled by ACLs).
func checkPermission(path string) error { return nil }
