package identity

import (
	"context"
	"errors"
	"time"

	"github.com/yellowman/authd/internal/cryptoutil"
)

const InvitationTTL = 24 * time.Hour

var ErrInvitation = errors.New("invalid or expired password setup link")

// Invitation is transient. Only its token hash may be stored.
type Invitation struct {
	UserID, Username, Email, Token string
}

func (s *Service) InviteUser(ctx context.Context, actor string, p Profile, roles []string, audit Audit) (Invitation, error) {
	p, err := NormalizeProfile(p)
	if err != nil {
		return Invitation{}, err
	}
	if p.Email == "" {
		return Invitation{}, Invalid("enter an email address when leaving the initial password blank")
	}
	if err := ValidateIDs(roles); err != nil {
		return Invitation{}, err
	}
	token, err := cryptoutil.RandomToken(32)
	if err != nil {
		return Invitation{}, err
	}
	id, err := s.Store.InviteUser(ctx, Hash(actor), NewUser{Profile: p, RoleIDs: roles}, Hash(token), time.Now().Add(InvitationTTL), audit)
	if err != nil {
		return Invitation{}, err
	}
	return Invitation{UserID: id, Username: p.Username, Email: p.Email, Token: token}, nil
}

func (s *Service) RenewInvitation(ctx context.Context, actor, userID string, audit Audit) (Invitation, error) {
	if !ValidID(userID) {
		return Invitation{}, Invalid("invalid user ID")
	}
	token, err := cryptoutil.RandomToken(32)
	if err != nil {
		return Invitation{}, err
	}
	target, err := s.Store.RenewInvitation(ctx, Hash(actor), userID, Hash(token), time.Now().Add(InvitationTTL), audit)
	if err != nil {
		return Invitation{}, err
	}
	return Invitation{UserID: userID, Username: target.Username, Email: target.Email, Token: token}, nil
}

func (s *Service) CompleteInvitation(ctx context.Context, token, password string, audit Audit) error {
	if !s.limiter.Allow("invite:"+audit.IP, 8, 15*time.Second) {
		return ErrRateLimited
	}
	if !cryptoutil.ValidToken(token) {
		return ErrInvitation
	}
	hash, err := s.hash(ctx, password)
	if err != nil {
		return err
	}
	return s.Store.CompleteInvitation(ctx, Hash(token), hash, audit)
}
