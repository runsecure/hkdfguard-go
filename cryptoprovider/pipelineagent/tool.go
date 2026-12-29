package pipelineagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/runsecure/hkdfguard-go/internal/printable"
)

const (
	// maxOutput is more than the tool prints for any value: MaxPlaintextLength in base64.
	maxOutput = 2 << 20

	// maxMessage is the most of the tool's standard error kept.
	maxMessage = 8 << 10
)

// ToolError reports a call hkdfguard-pipeline refused or failed.
type ToolError struct {
	// Command is the tool's command: start, encrypt, export or stop.
	Command string

	// ExitCode is the tool's: 1 for a failure, 2 for arguments it doesn't take (another version of
	// the tool, say), -1 when a signal ended it.
	ExitCode int

	// Message is what the tool wrote to standard error, made printable. It holds no secret value or
	// key, but may name files, hosts and the agent's socket.
	Message string
}

func (e *ToolError) Error() string {
	return fmt.Sprintf("pipelineagent: hkdfguard-pipeline %s failed (exit code %d): %s", e.Command, e.ExitCode, e.Message)
}

// run runs one of the tool's commands with input as its standard input, and returns its standard
// output. An error never quotes the arguments, which may name a secret.
func run(ctx context.Context, tool, command string, input []byte, arguments ...string) (string, error) {
	c := exec.CommandContext(ctx, tool, append([]string{command}, arguments...)...)
	c.Env = environment()
	if input != nil {
		// Written to the pipe straight from input: a bytes.Reader's WriteTo makes no copy.
		c.Stdin = bytes.NewReader(input)
	}
	stdout, stderr := &limitedBuffer{limit: maxOutput}, &limitedBuffer{limit: maxMessage}
	c.Stdout, c.Stderr = stdout, stderr
	c.WaitDelay = 5 * time.Second

	err := c.Run()
	if ctxErr := ctx.Err(); err != nil && ctxErr != nil {
		return "", fmt.Errorf("pipelineagent: hkdfguard-pipeline %s was stopped: %w", command, ctxErr)
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		message := strings.Join(strings.Fields(strings.TrimPrefix(stderr.String(), "error: ")), " ")
		return "", &ToolError{Command: command, ExitCode: exit.ExitCode(), Message: printable.Text(message)}
	}
	if err != nil {
		return "", fmt.Errorf("pipelineagent: running hkdfguard-pipeline %s: %w", command, err)
	}
	if stdout.truncated {
		return "", fmt.Errorf("pipelineagent: hkdfguard-pipeline %s printed over %d bytes", command, maxOutput)
	}
	return stdout.String(), nil
}

// environment is all of this process's environment the tool is given: no credential is in it.
func environment() []string {
	env := []string{}
	for _, name := range []string{"PATH", "HOME", "LANG", "TZ"} {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return env
}

// limitedBuffer keeps the first limit bytes written to it and drops the rest, so the tool never blocks
// on a full pipe.
type limitedBuffer struct {
	bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	keep := p
	if room := b.limit - b.Len(); len(keep) > room {
		keep = keep[:room]
		b.truncated = true
	}
	b.Buffer.Write(keep)
	return len(p), nil
}

func invalidArgument(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidArgument, printable.Text(fmt.Sprintf(format, args...)))
}
