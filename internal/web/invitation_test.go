package web

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/yellowman/authd/internal/identity"
)

type invitationStore struct {
	*testStore
	user      identity.NewUser
	token     []byte
	completed bool
}

func (m *invitationStore) InviteUser(_ context.Context, actor []byte, user identity.NewUser, token []byte, _ time.Time, _ identity.Audit) (string, error) {
	if !bytes.Equal(actor, identity.Hash(m.raw)) {
		return "", identity.ErrSession
	}
	m.user, m.token = user, token
	return userID, nil
}

func (m *invitationStore) CompleteInvitation(_ context.Context, token []byte, password string, _ identity.Audit) error {
	if m.completed || !bytes.Equal(token, m.token) {
		return identity.ErrInvitation
	}
	m.completed = true
	m.user.PasswordHash = password
	return nil
}

func TestAdminInvitationMailFailureLeavesPendingAccount(t *testing.T) {
	s, h, m := fixture(t, true)
	store := &invitationStore{testStore: m}
	s.auth.Store = store
	s.cfg.InvitationFrom = "accounts@example.test"
	var delivered identity.Invitation
	s.sendInvitation = func(_ context.Context, invite identity.Invitation) error {
		delivered = invite
		if !bytes.Equal(store.token, identity.Hash(invite.Token)) || store.user.PasswordHash != "" {
			t.Fatal("mail submission must follow creation of a passwordless account with a hashed token")
		}
		return errors.New("mail unavailable")
	}
	v := url.Values{"username": {"invited"}, "email": {"invited@example.test"}, "csrf_token": {s.auth.CSRF(m.raw, "session")}}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(s, m, "POST", "/admin/users/create", v, true))
	location := w.Header().Get("Location")
	if w.Code != 303 || !strings.Contains(location, "invitation=failed") || delivered.Email != "invited@example.test" || delivered.Token == "" {
		t.Fatalf("created user with unsent invitation was not reported: status %d", w.Code)
	}
	if strings.Contains(location, delivered.Token) || strings.Contains(w.Body.String(), delivered.Token) {
		t.Fatal("invitation token leaked in administrator response")
	}
}
