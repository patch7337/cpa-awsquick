// Package safego contains panic containment helpers for background goroutines.
//
// cpa-awsquick runs inside the CLIProxyAPI host process as a c-shared library: an unrecovered
// panic in ANY goroutine terminates the whole host (every provider, not just this plugin).
// Synchronous C entry points already recover; every background goroutine must defer Recover.
package safego

import (
	"fmt"
	"runtime/debug"
	"sync/atomic"
)

// Logger is the minimal structured logger used to report recovered panics.
type Logger interface {
	Log(level, message string, fields map[string]any)
}

type loggerBox struct{ l Logger }

var panicLogger atomic.Pointer[loggerBox]

// SetLogger installs the logger that receives recovered panic reports (nil disables logging).
func SetLogger(l Logger) {
	if l == nil {
		panicLogger.Store(nil)
		return
	}
	panicLogger.Store(&loggerBox{l: l})
}

// Recover must be invoked directly via defer at the top of a goroutine:
//
//	defer safego.Recover("pool.idleSweep", nil)
//
// It swallows the panic, logs it with a stack trace, and then runs onPanic (itself guarded) so
// callers can release resources or surface an error to the client.
func Recover(name string, onPanic func(err error)) {
	r := recover()
	if r == nil {
		return
	}
	err := fmt.Errorf("panic in %s: %v", name, r)
	if box := panicLogger.Load(); box != nil && box.l != nil {
		func() {
			defer func() { _ = recover() }()
			box.l.Log("error", err.Error(), map[string]any{
				"goroutine": name,
				"stack":     string(debug.Stack()),
			})
		}()
	}
	if onPanic != nil {
		func() {
			defer func() { _ = recover() }()
			onPanic(err)
		}()
	}
}

// Go runs fn in a new goroutine protected by Recover.
func Go(name string, fn func(), onPanic func(err error)) {
	go func() {
		defer Recover(name, onPanic)
		fn()
	}()
}
