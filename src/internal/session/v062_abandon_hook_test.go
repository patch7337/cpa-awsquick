package session

import (
	"slices"
	"testing"
	"time"
)

func TestV062AbandonHookCoversDropTTLAndLRU(t *testing.T) {
	record := func(m *Manager) *[]string {
		var got []string
		m.SetThreadAbandonedHook(func(_ SessionKey, threadID string) { got = append(got, threadID) })
		return &got
	}
	keyFor := func(conv string) SessionKey { return SessionKey{AuthID: "acct", ConversationKey: conv} }
	createdThread := func(m *Manager, conv string) string {
		plan := m.PrepareTurnWithContext(keyFor(conv), []string{"user:hi " + conv}, true, false, "", "")
		m.MarkThreadCreated(keyFor(conv), plan.ThreadID)
		return plan.ThreadID
	}

	t.Run("drop reports once", func(t *testing.T) {
		m := NewManager()
		got := record(m)
		th := createdThread(m, "c-drop")
		m.Drop(keyFor("c-drop"))
		m.Drop(keyFor("c-drop"))
		if !slices.Equal(*got, []string{th}) {
			t.Fatalf("Drop must report the created thread exactly once, got %v (thread %s)", *got, th)
		}
	})

	t.Run("lru eviction", func(t *testing.T) {
		m := NewManagerWithLimits(1, time.Hour)
		got := record(m)
		oldest := createdThread(m, "c-lru-1")
		time.Sleep(2 * time.Millisecond) // distinct LastUsedAt so the oldest entry is evicted
		createdThread(m, "c-lru-2")
		if !slices.Equal(*got, []string{oldest}) {
			t.Fatalf("LRU eviction must report the evicted thread, got %v (thread %s)", *got, oldest)
		}
	})

	t.Run("ttl eviction", func(t *testing.T) {
		m := NewManagerWithLimits(16, 10*time.Millisecond)
		got := record(m)
		expired := createdThread(m, "c-ttl")
		time.Sleep(30 * time.Millisecond)
		_ = m.PrepareTurnWithContext(keyFor("c-other"), []string{"user:x"}, true, false, "", "")
		if !slices.Equal(*got, []string{expired}) {
			t.Fatalf("TTL eviction must report the expired thread, got %v (thread %s)", *got, expired)
		}
	})

	t.Run("never created upstream", func(t *testing.T) {
		m := NewManagerWithLimits(1, time.Hour)
		got := record(m)
		_ = m.PrepareTurnWithContext(keyFor("c-new"), []string{"user:hi"}, true, false, "", "")
		m.Drop(keyFor("c-new"))
		if len(*got) != 0 {
			t.Fatalf("threads never created upstream must not be reported, got %v", *got)
		}
	})

	t.Run("hook panic is contained", func(t *testing.T) {
		m := NewManager()
		m.SetThreadAbandonedHook(func(SessionKey, string) { panic("hook bug") })
		createdThread(m, "c-panic")
		m.Drop(keyFor("c-panic"))
		if m.Len() != 0 {
			t.Fatalf("a panicking hook must not interrupt the drop")
		}
	})
}
