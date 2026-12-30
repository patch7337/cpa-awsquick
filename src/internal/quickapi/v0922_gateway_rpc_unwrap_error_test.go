package quickapi

import (
	"net/http"
	"testing"
)

func TestV0922UnwrapRPCResponseGatewayExceptionEnvelopes(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		wantStatus int
	}{
		{
			name:       "errorCode_expired_token",
			raw:        `{"errorCode":"ExpiredTokenException","message":"The security token included in the request is expired"}`,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "ErrorCode_access_denied",
			raw:        `{"ErrorCode":"AccessDeniedException","Message":"forbidden"}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "errorCode_throttling",
			raw:        `{"errorCode":"ThrottlingException","message":"throttled"}`,
			wantStatus: http.StatusTooManyRequests,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, status, err := UnwrapRPCResponse(true, []byte(tc.raw))
			if err == nil {
				t.Fatalf("expected error for %s, got nil (status=%d)", tc.name, status)
			}
			if status != tc.wantStatus {
				t.Fatalf("expected status=%d, got %d (err=%v)", tc.wantStatus, status, err)
			}
		})
	}
}
