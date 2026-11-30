package nativecmd

import (
	"context"
	"errors"
	"time"
)

// retryOnDeadline runs attempt, and runs it once more when the caller's deadline
// is what ended the first run rather than the command.
//
// Why this exists. A cold Windows host spends its first PowerShell start
// discovering the CIM modules it is asked for, and that discovery can take the
// caller's entire budget in a single attempt. exec kills the process at the
// deadline and reports an ExitError — not context.DeadlineExceeded — so the
// caller cannot tell a cold start from a real failure by looking at the error.
// It could only look at the context, which is what this does. Without it, a
// cold host answers the process and socket collectors with an empty table and
// no warning, which reads exactly like a host with no processes at all.
//
// The deadline is the only retried case, and the retry is bounded by what the
// caller already allowed. A command that failed on its own — a parse error, a
// missing cmdlet, output over the collection limit — fails again for the same
// reason, so a second run only pays the cost twice. A cancelled context is the
// caller going away, and honouring that is more important than the finding.
func retryOnDeadline(ctx context.Context, attempt func(context.Context) ([]byte, bool, error)) ([]byte, bool, error) {
	budget := time.Duration(0)
	if deadline, ok := ctx.Deadline(); ok {
		budget = time.Until(deadline)
	}
	output, warned, err := attempt(ctx)
	if err == nil || budget <= 0 {
		return output, warned, err
	}
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return output, warned, err
	}

	// The caller's budget is spent, so the warm attempt needs one of its own:
	// the same length, carrying the caller's values but not its cancellation.
	// WithoutCancel matters here — WithTimeout on the spent context would give
	// the retry a deadline that had already passed.
	warm, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget)
	defer cancel()
	return attempt(warm)
}
