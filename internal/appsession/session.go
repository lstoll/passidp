// Package appsession holds passidp-wide helpers for the browser session.
// Session data itself lives in typed keys owned by the packages that use it.
package appsession

import (
	"context"
	"errors"
	"net/http"

	"lds.li/session"
)

// Save persists the request session's pending changes.
//
// A device-bound session that arrived without a valid bound proof is loaded
// as anonymous and refuses Save. That browser can no longer use the bound
// session, so rather than failing the request (leaving the user stuck until
// they clear cookies) the anonymous session is established in its place.
func Save(ctx context.Context, w http.ResponseWriter) error {
	sess := session.FromContext(ctx)
	err := sess.Save(ctx, w)
	if errors.Is(err, session.ErrDeviceBindingRequired) {
		return sess.Renew(ctx, w, session.WithFreshLifetime())
	}
	return err
}
