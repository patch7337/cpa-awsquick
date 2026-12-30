package safego

import (
	"strings"
	"sync"
	"testing"
	"time"
)

type captureLogger struct {
	mu   sync.Mutex
	msgs []string
}

func (c *captureLogger) Log(level, message string, fields map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, level+":"+message)
}

func TestRecoverContainsPanicLogsAndRunsHook(t *testing.T) {
	logger := &captureLogger{}
	SetLogger(logger)
	defer SetLogger(nil)

	done := make(chan error, 1)
	Go("test.worker", func() {
		var m map[string]int
		m["boom"] = 1 // nil map write panics
	}, func(err error) { done <- err })

	err := <-done
	if err == nil || !strings.Contains(err.Error(), "panic in test.worker") {
		t.Fatalf("expected wrapped panic error, got %v", err)
	}
	logger.mu.Lock()
	defer logger.mu.Unlock()
	if len(logger.msgs) != 1 || !strings.HasPrefix(logger.msgs[0], "error:panic in test.worker") {
		t.Fatalf("expected one error log, got %v", logger.msgs)
	}
}

func TestRecoverSurvivesPanickingHookAndLogger(t *testing.T) {
	SetLogger(panicLogger2{})
	defer SetLogger(nil)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		func() {
			defer Recover("nested", func(error) { panic("hook panic") })
			panic("primary")
		}()
	}()
	// Recover must outlive BOTH a panicking onPanic hook and a panicking logger: the primary
	// panic is swallowed, the outer goroutine keeps running, and the deferred close still fires.
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("Recover leaked a panic past a panicking hook+logger; goroutine never finished")
	}
	// A subsequent Recover on the same package must still be fully functional (logger box intact).
	SetLogger(nil)
	survived := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Recover re-panicked after surviving hook+logger panic: %v", r)
			}
		}()
		defer Recover("after", func(error) { survived = true })
		panic("again")
	}()
	if !survived {
		t.Fatal("onPanic hook did not run after Recover survived a hook+logger panic")
	}
}

type panicLogger2 struct{}

func (panicLogger2) Log(string, string, map[string]any) { panic("logger panic") }

func TestRecoverNoPanicIsNoop(t *testing.T) {
	called := false
	func() {
		defer Recover("noop", func(error) { called = true })
	}()
	if called {
		t.Fatalf("onPanic must not run without a panic")
	}
}
