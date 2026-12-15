package aiauth

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type sleepFunc func(ctx context.Context, d time.Duration) error

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// pollOutcome is the result of one device-code token poll.
type pollOutcome int

const (
	pollPending  pollOutcome = iota // authorization still pending; poll again
	pollSlowDown                    // server asked for a slower rate; add 5s to the interval
	pollDone                        // user approved; the poll callback has stored the result
)

const (
	minDevicePollInterval = time.Second
	slowDownIncrement     = 5 * time.Second
	defaultDeviceExpiry   = 15 * time.Minute
)

// deviceNow is the clock used for device-flow deadlines. Tests replace it.
var deviceNow = time.Now

// pollDevice polls per RFC 8628 until pollDone, an error, cancellation, or expiry.
// The first poll happens immediately. Each slow_down adds 5 seconds to the interval.
func pollDevice(ctx context.Context, interval, expiresIn time.Duration, sleep sleepFunc, poll func(context.Context) (pollOutcome, error)) error {
	if sleep == nil {
		sleep = sleepCtx
	}
	if interval < minDevicePollInterval {
		interval = minDevicePollInterval
	}
	if expiresIn <= 0 {
		expiresIn = defaultDeviceExpiry
	}
	deadline := deviceNow().Add(expiresIn)
	slowDowns := 0

	for deviceNow().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%w: %v", ErrLoginCancelled, err)
		}
		out, err := poll(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("%w: %v", ErrLoginCancelled, ctx.Err())
			}
			return err
		}
		if out == pollDone {
			return nil
		}
		if out == pollSlowDown {
			slowDowns++
			interval += slowDownIncrement
		}
		wait := interval
		if remaining := deadline.Sub(deviceNow()); wait > remaining {
			wait = remaining
		}
		if wait <= 0 {
			break
		}
		if err := sleep(ctx, wait); err != nil {
			return fmt.Errorf("%w: %v", ErrLoginCancelled, err)
		}
	}
	if slowDowns > 0 {
		return fmt.Errorf("%w after slow_down responses; check the system clock (common in WSL or VMs)", ErrDeviceTimeout)
	}
	return ErrDeviceTimeout
}

// flexInt accepts a JSON number or a numeric string. Some servers send
// "interval" as a string.
type flexInt int64

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(strings.Trim(string(b), `"`))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return err
	}
	*f = flexInt(n)
	return nil
}
