package db

import (
	"context"
	"database/sql"
	"errors"

	"github.com/yellowman/authd/internal/identity"
)

// Operator recovery is deliberately outside the HTTP identity.Store interface.
// Require the actual owner login, including when the DSN requests SET ROLE.
func LookupResetTarget(ctx context.Context, pool *sql.DB, username string) (identity.User, error) {
	return resetTarget(ctx, pool, username)
}

func resetTarget(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, username string) (identity.User, error) {
	var user identity.User
	var owner bool
	err := q.QueryRowContext(ctx, `SELECT current_user = session_user AND
		(SELECT count(*) = 2 FROM pg_catalog.pg_class
		 WHERE oid IN ('users'::regclass, 'password_credentials'::regclass)
		 AND relowner = current_user::regrole::oid)`).Scan(&owner)
	if err != nil {
		return user, err
	}
	if !owner {
		return user, identity.ErrForbidden
	}
	err = q.QueryRowContext(ctx, `SELECT id::text,username,updated_at FROM users
		WHERE lower(username)=lower($1) AND enabled AND deleted_at IS NULL`, username).
		Scan(&user.ID, &user.Username, &user.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return user, identity.ErrCredentials
	}
	return user, err
}

func ResetPasswordAsOwner(ctx context.Context, pool *sql.DB, target identity.User, hash string) error {
	store := IdentityStore{DB: pool}
	return store.write(ctx, func(tx *sql.Tx) error {
		// The prompt and Argon2 work run outside the authority lock.
		current, err := resetTarget(ctx, tx, target.Username)
		if err != nil {
			return err
		}
		if current.ID != target.ID || !current.UpdatedAt.Equal(target.UpdatedAt) {
			return identity.ErrConflict
		}
		if err := setPassword(ctx, tx, current.ID, hash, true); err != nil {
			return err
		}
		return audit(ctx, tx, "user.operator_password_reset", "", "user", current.ID, identity.Audit{})
	})
}
