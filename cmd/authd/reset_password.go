package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/term"

	"github.com/yellowman/authd/internal/db"
	"github.com/yellowman/authd/internal/identity"
	"github.com/yellowman/authd/internal/password"
)

func resetPassword(ctx context.Context, pool *sql.DB, username string) error {
	profile, err := identity.NormalizeProfile(identity.Profile{Username: username})
	if err != nil {
		return err
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return errors.New("reset-password requires an interactive terminal")
	}
	if err := db.CheckSchema(ctx, pool); err != nil {
		return errors.New("cannot verify authd schema for recovery")
	}
	target, err := db.LookupResetTarget(ctx, pool, profile.Username)
	switch {
	case errors.Is(err, identity.ErrForbidden):
		return errors.New("reset-password requires the authd schema owner login")
	case errors.Is(err, identity.ErrCredentials):
		return errors.New("no enabled account with that username")
	case err != nil:
		return errors.New("could not check the recovery account")
	}
	fmt.Fprintf(os.Stderr, "Reset password for %q and revoke its provider sessions and refresh grants.\n", target.Username)
	hash, err := readResetHash(ctx, fd)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := db.ResetPasswordAsOwner(ctx, pool, target, hash); err != nil {
		if errors.Is(err, identity.ErrConflict) || errors.Is(err, identity.ErrCredentials) {
			return errors.New("account changed during recovery, check the username and start again")
		}
		return errors.New("could not confirm password reset, check the operator audit event")
	}
	fmt.Fprintln(os.Stdout, "Password reset. Sign in with the temporary password and change it on Account.")
	return nil
}

func readResetHash(ctx context.Context, fd int) (string, error) {
	state, err := term.GetState(fd)
	if err != nil {
		return "", errors.New("cannot read terminal settings")
	}
	// SIGINT cancels the command context even while terminal input is blocked.
	defer term.Restore(fd, state)
	read := func(prompt string) ([]byte, error) {
		fmt.Fprint(os.Stderr, prompt)
		defer fmt.Fprintln(os.Stderr)
		result := make(chan []byte, 1)
		go func() {
			value, err := term.ReadPassword(fd)
			if err != nil {
				value = nil
			}
			result <- value
		}()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case value := <-result:
			if len(value) == 0 {
				return nil, errors.New("password entry cancelled")
			}
			return value, nil
		}
	}
	first, err := read("Temporary password (at least 12 characters): ")
	if err != nil {
		return "", err
	}
	defer clear(first)
	second, err := read("Confirm temporary password: ")
	if err != nil {
		return "", err
	}
	defer clear(second)
	if !bytes.Equal(first, second) {
		return "", errors.New("passwords differ")
	}
	return password.HashPassword(string(first), password.DefaultArgon2Params)
}
