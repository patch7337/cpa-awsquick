package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
)

type v093PlainBridge struct{}

func (v093PlainBridge) Log(string, string, map[string]any)          {}
func (v093PlainBridge) StreamEmit(string, []byte, *abi.Error) error { return nil }
func (v093PlainBridge) StreamClose(string, *abi.Error) error        { return nil }
func (v093PlainBridge) ContextDone(string) (abi.HostContextDoneResponse, error) {
	return abi.HostContextDoneResponse{}, nil
}
func (v093PlainBridge) ContextWait(string, int64) (abi.HostContextWaitResponse, error) {
	return abi.HostContextWaitResponse{}, nil
}
func (v093PlainBridge) AuthList() ([]abi.HostAuthFileEntry, error) { return nil, nil }
func (v093PlainBridge) AuthGet(string) (abi.HostAuthGetResponse, error) {
	return abi.HostAuthGetResponse{}, nil
}
func (v093PlainBridge) AuthSave(string, []byte) error { return nil }

type v093UsageBridge struct{ v093PlainBridge }

func (v093UsageBridge) StreamCloseWithUsage(string, *abi.Error, []abi.UsageMeasurement) error {
	return nil
}

func TestV093WatchedBridgeCapabilityAndQuiesceWGRotation(t *testing.T) {
	// [P1-2] wrapWatchedStreamBridge must expose abi.StreamUsageCloser iff underlying bridge does.
	plainWrapped := wrapWatchedStreamBridge(v093PlainBridge{}, nil)
	if _, ok := plainWrapped.(abi.StreamUsageCloser); ok {
		t.Fatal("plain bridge wrapper must NOT implement abi.StreamUsageCloser")
	}
	usageWrapped := wrapWatchedStreamBridge(v093UsageBridge{}, nil)
	if _, ok := usageWrapped.(abi.StreamUsageCloser); !ok {
		t.Fatal("usage bridge wrapper MUST implement abi.StreamUsageCloser")
	}

	// [P1-10] Concurrent tryAcquireWatch + quiesce WaitGroup rotation must be -race clean.
	r := &pluginRuntime{}
	adapter := &lifecycleAdapter{rt: r}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, rel := r.tryAcquireWatch()
				rel()
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			_ = adapter.quiesce(ctx, false)
		}()
	}
	wg.Wait()
}
