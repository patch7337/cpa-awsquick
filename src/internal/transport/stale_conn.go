package transport

import (
	"context"
	"errors"
	"io"
	"strings"
	"syscall"
)

type staleConnRetryKey struct{}

// WithStaleConnRetry marks ctx so DoQuickREST retries ONCE when the first attempt fails because
// a pooled keep-alive connection was already closed by the server (EOF / connection reset /
// broken pipe). Use it only for replay-safe operations (uploads, attachment registration,
// session delete/purge): a POST that reached the server may be executed twice.
func WithStaleConnRetry(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, staleConnRetryKey{}, true)
}

func staleConnRetryEnabled(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(staleConnRetryKey{}).(bool)
	return v
}

// IsStaleConnError reports whether err looks like a reused keep-alive socket closed by the peer.
func IsStaleConnError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	lc := strings.ToLower(err.Error())
	for _, hint := range []string{
		"connection reset",
		"broken pipe",
		"server closed idle connection",
		"use of closed network connection",
		"forcibly closed by the remote host",   // Windows WSAECONNRESET
		"aborted by the software in your host", // Windows WSAECONNABORTED
		"connection was aborted",
		"unexpected eof",
	} {
		if strings.Contains(lc, hint) {
			return true
		}
	}
	return false
}
