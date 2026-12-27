//go:build !windows

package pipelinetest

import "syscall"

// The tests' folders must be ones only their owner can write, or a writer refuses them; t.TempDir
// creates them with the umask, which on many Linux systems lets the owner's group write.
func init() { syscall.Umask(0o022) }
