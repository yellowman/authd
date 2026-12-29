//go:build integration

package db_test

import (
	"errors"
	"testing"
	"time"

	"github.com/yellowman/authd/internal/identity"
)

func TestPostgresPasswordSetupInvitation(t *testing.T) {
	s, ctx := postgres(t)
	admin, actor := bootstrap(t, ctx, s)
	data, err := s.AdminData(ctx, actor.TokenHash)
	require(t, err)
	role := findRole(t, data, "system-admin")
	profile := identity.Profile{Username: "invited", Email: "invited@example.test"}
	user := identity.NewUser{Profile: profile, RoleIDs: []string{role.ID}}
	expiry := time.Now().Add(time.Hour)
	first := identity.Hash(token(t))
	if _, err = s.InviteUser(ctx, identity.Hash(token(t)), user, first, expiry, auditFixture); err == nil {
		t.Fatal("invitation allowed without an administrator session")
	}
	id, err := s.InviteUser(ctx, actor.TokenHash, user, first, expiry, auditFixture)
	require(t, err)
	pending, err := s.LoginRecord(ctx, profile.Username)
	require(t, err)
	if pending.PasswordHash != "" || pending.User.EmailVerified {
		t.Fatal("invitation prematurely set credentials or verified email")
	}
	if err = s.DeleteUser(ctx, actor.TokenHash, admin.User.ID, auditFixture); !errors.Is(err, identity.ErrLastAdmin) {
		t.Fatalf("pending admin counted as a usable administrator: %v", err)
	}
	renewed := identity.Hash(token(t))
	_, err = s.RenewInvitation(ctx, actor.TokenHash, id, renewed, expiry, auditFixture)
	require(t, err)
	rejected := func(hash []byte) {
		t.Helper()
		if err := s.CompleteInvitation(ctx, hash, "unused-test-hash", auditFixture); !errors.Is(err, identity.ErrInvitation) {
			t.Fatalf("invalid invitation accepted: %v", err)
		}
	}
	rejected(first)
	profile.Email = "changed@example.test"
	require(t, s.EditUser(ctx, actor.TokenHash, identity.UserEdit{
		ID: id, Profile: profile, Enabled: true, RoleIDs: user.RoleIDs, ExpectedUpdatedAt: pending.User.UpdatedAt,
	}, auditFixture))
	rejected(renewed)
	expired := identity.Hash(token(t))
	_, err = s.RenewInvitation(ctx, actor.TokenHash, id, expired, time.Now().Add(-time.Minute), auditFixture)
	require(t, err)
	rejected(expired)
	valid := identity.Hash(token(t))
	target, err := s.RenewInvitation(ctx, actor.TokenHash, id, valid, expiry, auditFixture)
	require(t, err)
	if target.Email != profile.Email {
		t.Fatalf("invitation sent to stale email: %q", target.Email)
	}
	const passwordHash = "repository-test-setup-hash"
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- s.CompleteInvitation(ctx, valid, passwordHash, auditFixture) }()
	}
	firstErr, secondErr := <-results, <-results
	if !(firstErr == nil && errors.Is(secondErr, identity.ErrInvitation) ||
		secondErr == nil && errors.Is(firstErr, identity.ErrInvitation)) {
		t.Fatalf("setup must succeed exactly once: %v, %v", firstErr, secondErr)
	}
	completed, err := s.LoginRecord(ctx, profile.Username)
	require(t, err)
	if completed.PasswordHash != passwordHash || !completed.User.EmailVerified || completed.User.Email != profile.Email {
		t.Fatal("setup did not persist both the password and verified email")
	}
	rejected(valid)
}
