package auth

import (
	"context"
	"time"
	"uuid"

	"lds.li/session"
)

const authFlowValidFor = 10 * time.Minute

// loginState records the user logged in to the browser session.
type loginState struct {
	UserID          uuid.UUID `json:"userId"`
	AuthenticatedAt time.Time `json:"authenticatedAt,omitzero"`
	ExpiresAt       time.Time `json:"expiresAt"`
}

// authFlow is an in-progress passkey login.
type authFlow struct {
	ReturnTo       string    `json:"returnTo,omitzero"`
	PasskeyRequest []byte    `json:"passkeyRequest,omitzero"`
	StartedAt      time.Time `json:"startedAt,omitzero"`
}

var (
	loginKey = session.NewKey[loginState]("auth.login")
	flowsKey = session.NewKey[map[string]authFlow]("auth.flows")
)

// currentLogin returns the session's unexpired login.
func currentLogin(ctx context.Context) (loginState, bool) {
	ls, ok := loginKey.Get(session.FromContext(ctx))
	if !ok || time.Now().After(ls.ExpiresAt) {
		return loginState{}, false
	}
	return ls, true
}

// UserIDFromContext returns the logged in user from the session accessible in
// the context.
func UserIDFromContext(ctx context.Context) (*uuid.UUID, bool) {
	ls, ok := currentLogin(ctx)
	if !ok {
		return nil, false
	}
	return &ls.UserID, true
}

// AuthTimeFromContext returns when the user last actively authenticated.
func AuthTimeFromContext(ctx context.Context) (time.Time, bool) {
	ls, ok := currentLogin(ctx)
	if !ok || ls.AuthenticatedAt.IsZero() {
		return time.Time{}, false
	}
	return ls.AuthenticatedAt, true
}
