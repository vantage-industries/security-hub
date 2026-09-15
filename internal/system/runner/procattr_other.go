//go:build !unix

package runner

import "os/exec"

func configure(c *exec.Cmd) {
	c.WaitDelay = waitDelay
}
