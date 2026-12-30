package auth

import (
	"errors"
	"strings"
	"syscall"
)

func isAddrInUseError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	lc := strings.ToLower(err.Error())
	return strings.Contains(lc, "address already in use") || strings.Contains(lc, "only one usage of each socket address")
}
