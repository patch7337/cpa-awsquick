package accountgov

import "testing"

func TestCoordinatorLoadAndCrossPoolEviction(t *testing.T) {
	coord := NewCoordinator()
	stdIdle := 2
	stdActive := 1
	natParked := 2
	natBusy := 0
	evictedStd := 0
	evictedNat := 0

	coord.SetStdPoolHooks(
		func(string) (bool, int, int, int) { return false, stdActive, stdIdle, 0 },
		func(string) bool {
			if stdIdle > 0 {
				stdIdle--
				evictedStd++
				return true
			}
			return false
		},
		func(string) int {
			n := stdIdle
			stdIdle = 0
			evictedStd += n
			return n
		},
	)
	coord.SetNativePoolHooks(
		func(string) (int, int) { return natParked, natBusy },
		func(string) bool {
			if natParked > 0 {
				natParked--
				evictedNat++
				return true
			}
			return false
		},
	)

	snap := coord.Snapshot("acct-1")
	if snap.BusyRuns() != 1 || snap.TotalRuns() != 3 || snap.TotalOpenWS() != 5 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// PrepareWSDial prefers idle standard sockets before touching parked native sessions.
	if got := coord.PrepareWSDial("acct-1", DefaultSoftWSCap); got != 2 || evictedStd != 2 || evictedNat != 0 {
		t.Fatalf("expected 2 std idle evicted first, got total=%d std=%d nat=%d", got, evictedStd, evictedNat)
	}

	// EnsureRunSlotForStdTurn evicts parked native runs so std turns never stall at 2-run cap.
	natParked = 2
	stdActive = 0
	if got := coord.EnsureRunSlotForStdTurn("acct-1"); got != 1 || natParked != 1 {
		t.Fatalf("expected 1 parked native evicted, got=%d rem=%d", got, natParked)
	}

	release := coord.AcquireBackgroundWS("acct-1")
	if s := coord.Snapshot("acct-1"); s.BgActive != 1 {
		t.Fatalf("expected bgWS=1, got %d", s.BgActive)
	}
	release()
	release()
	if s := coord.Snapshot("acct-1"); s.BgActive != 0 {
		t.Fatalf("expected bgWS=0 after double release, got %d", s.BgActive)
	}
}
