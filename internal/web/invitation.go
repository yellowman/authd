package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"os/exec"
	"strings"
	"time"

	"github.com/yellowman/authd/internal/cryptoutil"
	"github.com/yellowman/authd/internal/identity"
)

func (s *Server) sendSetup(ctx context.Context, invite identity.Invitation) error {
	// The fragment stays in the browser. Proxies and access logs do not see it.
	link := s.cfg.Issuer + "/activate#" + invite.Token
	from := (&mail.Address{Address: s.cfg.InvitationFrom}).String()
	to := (&mail.Address{Address: invite.Email}).String()
	message := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: Set up your account\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n"+
		"An administrator has created an account for you.\r\n\r\nUsername: %s\r\n\r\n"+
		"Set your password and verify your email address using this link:\r\n\r\n%s\r\n\r\n"+
		"This link works once and expires in 24 hours. If you weren't expecting this, ignore this email.\r\n", from, to, invite.Username, link)
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/sendmail", "-oi", "-t", "-f", s.cfg.InvitationFrom)
	cmd.Stdin = strings.NewReader(message)
	return cmd.Run()
}

func (s *Server) deliverInvite(w http.ResponseWriter, r *http.Request, invite identity.Invitation) {
	status := "sent"
	if err := s.sendInvitation(r.Context(), invite); err != nil {
		status = "failed"
		// Mailer errors can contain recipient details; keep logs generic.
		slog.Warn("invitation mail submission failed")
	}
	http.Redirect(w, r, "/admin/?user="+invite.UserID+"&invitation="+status, http.StatusSeeOther)
}

func (s *Server) resendInvitation(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := s.user(w, r, true, false)
	if !ok {
		return
	}
	if s.cfg.InvitationFrom == "" {
		s.failure(w, r, identity.Invalid("password setup email is not configured"))
		return
	}
	invite, err := s.auth.RenewInvitation(r.Context(), raw, r.PostForm.Get("id"), auditInfo(w, r))
	if err != nil {
		s.failure(w, r, err)
		return
	}
	s.deliverInvite(w, r, invite)
}

func (s *Server) activate(w http.ResponseWriter, r *http.Request) {
	s.activationForm(w, r, http.StatusOK, "", "")
}

func (s *Server) activationForm(w http.ResponseWriter, r *http.Request, status int, token, message string) {
	csrf, err := s.browserCSRF(w, r)
	if err != nil {
		s.failure(w, r, err)
		return
	}
	d := s.data("Set your password")
	d.CSRF, d.Secret, d.Error = csrf, token, message
	s.render(w, status, "activate.html", d)
}

func (s *Server) activatePost(w http.ResponseWriter, r *http.Request) {
	if err := s.anonForm(w, r); err != nil {
		s.failure(w, r, err)
		return
	}
	token := strings.TrimSpace(r.PostForm.Get("invitation"))
	// Without JavaScript, accept the full link copied from the email.
	token = strings.TrimPrefix(token, s.cfg.Issuer+"/activate#")
	if !cryptoutil.ValidToken(token) {
		s.failure(w, r, identity.ErrInvitation)
		return
	}
	password := r.PostForm.Get("password")
	if password != r.PostForm.Get("password_confirmation") {
		s.activationForm(w, r, http.StatusBadRequest, token, "The passwords do not match.")
		return
	}
	if err := s.auth.CompleteInvitation(r.Context(), token, password, auditInfo(w, r)); err != nil {
		var invalid *identity.InputError
		if errors.As(err, &invalid) {
			s.activationForm(w, r, http.StatusBadRequest, token, invalid.Message)
		} else {
			s.failure(w, r, err)
		}
		return
	}
	d := s.data("Account ready")
	d.Notice = "Your password is set and your email address is verified. You can now sign in."
	s.render(w, http.StatusOK, "message.html", d)
}
