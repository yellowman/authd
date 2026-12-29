package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/yellowman/authd/internal/identity"
)

func saveInvitation(ctx context.Context, tx *sql.Tx, id, email string, token []byte, expires time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO user_invitations(user_id,email,token_hash,expires_at)
      VALUES($1::uuid,$2,$3,$4) ON CONFLICT(user_id) DO UPDATE
      SET email=EXCLUDED.email,token_hash=EXCLUDED.token_hash,expires_at=EXCLUDED.expires_at`, id, email, token, expires)
	return err
}

func (s *IdentityStore) InviteUser(ctx context.Context, actor []byte, u identity.NewUser, token []byte, expires time.Time, a identity.Audit) (id string, err error) {
	err = s.write(ctx, func(tx *sql.Tx) error {
		se, err := requireSession(ctx, tx, actor, true, true, false)
		if err != nil {
			return err
		}
		u.PasswordHash = ""
		u.ForcePasswordChange = false
		id, err = insertUser(ctx, tx, u)
		if err != nil {
			return err
		}
		if err = saveInvitation(ctx, tx, id, u.Email, token, expires); err != nil {
			return err
		}
		return audit(ctx, tx, "user.invited", se.User.ID, "user", id, a)
	})
	return
}

func (s *IdentityStore) RenewInvitation(ctx context.Context, actor []byte, id string, token []byte, expires time.Time, a identity.Audit) (target identity.Profile, err error) {
	err = s.write(ctx, func(tx *sql.Tx) error {
		se, err := requireSession(ctx, tx, actor, true, true, false)
		if err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT u.username,u.email FROM users u WHERE u.id=$1::uuid AND u.enabled AND u.deleted_at IS NULL
          AND coalesce(u.email,'')<>'' AND NOT EXISTS(SELECT 1 FROM password_credentials p WHERE p.user_id=u.id) FOR UPDATE`, id).Scan(&target.Username, &target.Email)
		if errors.Is(err, sql.ErrNoRows) {
			return identity.Invalid("password setup requires an enabled account with an email address and no password")
		}
		if err != nil {
			return err
		}
		if err = saveInvitation(ctx, tx, id, target.Email, token, expires); err != nil {
			return err
		}
		return audit(ctx, tx, "user.invitation_renewed", se.User.ID, "user", id, a)
	})
	return
}

func (s *IdentityStore) CompleteInvitation(ctx context.Context, token []byte, password string, a identity.Audit) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var id string
		err := tx.QueryRowContext(ctx, `SELECT u.id::text FROM user_invitations i JOIN users u ON u.id=i.user_id
          WHERE i.token_hash=$1 AND i.expires_at>now() AND u.enabled AND u.deleted_at IS NULL AND u.email=i.email
          AND NOT EXISTS(SELECT 1 FROM password_credentials p WHERE p.user_id=u.id) FOR UPDATE OF u,i`, token).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return identity.ErrInvitation
		}
		if err != nil {
			return err
		}
		if err = setPassword(ctx, tx, id, password, false); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE users SET email_verified=true WHERE id=$1::uuid`, id); err != nil {
			return err
		}
		return audit(ctx, tx, "user.invitation_completed", id, "user", id, a)
	})
}
