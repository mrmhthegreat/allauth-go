package mfa

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/allauth-go/allauth-go/core"
)

// webauthnUser adapts a stored user to the go-webauthn interface.
type webauthnUser struct {
	id          []byte
	name        string
	displayName string
	creds       []webauthn.Credential
}

func (u *webauthnUser) WebAuthnID() []byte                         { return u.id }
func (u *webauthnUser) WebAuthnName() string                       { return u.name }
func (u *webauthnUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *webauthnUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// buildWAUser loads the user's webauthn view.
func (s *Service) buildWAUser(r *http.Request, u *core.User) (*webauthnUser, error) {
	pks, err := s.Store.GetPasskeysForUser(r.Context(), u.ID)
	if err != nil {
		return nil, err
	}
	creds := make([]webauthn.Credential, 0, len(pks))
	for i := range pks {
		cid, err := base64.RawStdEncoding.DecodeString(pks[i].CredentialID)
		if err != nil {
			continue
		}
		cred := webauthn.Credential{
			ID:              cid,
			PublicKey:       pks[i].PublicKey,
			AttestationType: pks[i].AttestationType,
			Authenticator: webauthn.Authenticator{
				AAGUID:       parseAAGUID(pks[i].AAGUID),
				SignCount:    pks[i].SignCount,
				CloneWarning: pks[i].CloneWarning,
			},
		}
		creds = append(creds, cred)
	}
	display := u.Username
	if e, err := s.PrimaryEmail(r.Context(), u.ID); err == nil {
		display = e.Email
	}
	id, err := hexUserID(u.ID)
	if err != nil {
		return nil, err
	}
	return &webauthnUser{id: id, name: u.Username, displayName: display, creds: creds}, nil
}

func hexUserID(id string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil {
		// opaque ids: derive a stable 32-byte key
		sum := core.HashToken(id)
		return []byte(sum[:32]), nil
	}
	return raw, nil
}

func parseAAGUID(s string) []byte {
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		b = []byte(s)
	}
	return b
}

func (s *Service) webauthn() (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{
		RPID:          s.Opts.Passkey.RPID,
		RPDisplayName: s.Opts.Passkey.RPName,
		RPOrigins:     s.Opts.Passkey.RPOrigins,
	})
}

// PasskeysPage lists credentials; the embedded template carries the
// browser-side ceremony script.
func (s *Service) PasskeysPage(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.Passkey.Enabled {
		s.Responder.Error(w, r, core.WithStatus(404, fmt.Errorf("passkeys are disabled")))
		return
	}
	u := core.UserFromRequest(r)
	if u == nil {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	pks, _ := s.Store.GetPasskeysForUser(r.Context(), u.ID)
	if core.ModeOf(r) == core.ModeJSON {
		s.Responder.OK(w, r, "", "", map[string]any{"passkeys": pks})
		return
	}
	s.Responder.Page(w, r, core.TplPasskeys, map[string]any{
		"title":      "Passkeys",
		"passkeys":   pks,
		"api_begin":  s.Opts.APIPrefix + "/mfa/passkeys/register/begin",
		"api_finish": s.Opts.APIPrefix + "/mfa/passkeys/register/finish",
		"delete_url": s.Opts.HTMLPrefix + "/mfa/passkeys/delete",
		"login_url":  s.Opts.HTMLPrefix + "/login",
	})
}

func (s *Service) jsonError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": "error",
		"errors": []map[string]string{{"code": "webauthn", "message": msg}},
	})
}

// PasskeyRegisterBegin starts the attestation ceremony.
func (s *Service) PasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.Passkey.Enabled {
		s.jsonError(w, http.StatusNotFound, "passkeys are disabled")
		return
	}
	u := core.UserFromRequest(r)
	if u == nil {
		s.jsonError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	wa, err := s.webauthn()
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	wu, err := s.buildWAUser(r, u)
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	options, sessionData, err := wa.BeginRegistration(wu)
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess := core.SessionFromRequest(r)
	b, _ := json.Marshal(sessionData)
	sess.Set(core.SessWebAuthnReg, string(b))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "data": map[string]any{"options": options}})
}

// PasskeyRegisterFinish stores the new credential.
func (s *Service) PasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.Passkey.Enabled {
		s.jsonError(w, http.StatusNotFound, "passkeys are disabled")
		return
	}
	u := core.UserFromRequest(r)
	if u == nil {
		s.jsonError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	sess := core.SessionFromRequest(r)
	raw := sess.Get(core.SessWebAuthnReg)
	if raw == "" {
		s.jsonError(w, http.StatusBadRequest, "no registration in progress")
		return
	}
	var sd webauthn.SessionData
	if err := json.Unmarshal([]byte(raw), &sd); err != nil {
		s.jsonError(w, http.StatusBadRequest, "session data corrupted")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(r.Body)
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, "invalid attestation: "+err.Error())
		return
	}
	wa, err := s.webauthn()
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	wu, err := s.buildWAUser(r, u)
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cred, err := wa.CreateCredential(wu, sd, parsed)
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, "registration failed: "+err.Error())
		return
	}
	sess.Unset(core.SessWebAuthnReg)
	pk := &core.Passkey{
		ID:              core.GenerateToken(16),
		UserID:          u.ID,
		CredentialID:    base64.RawStdEncoding.EncodeToString(cred.ID),
		PublicKey:       cred.PublicKey,
		AttestationType: cred.AttestationType,
		AAGUID:          base64.RawStdEncoding.EncodeToString(cred.Authenticator.AAGUID[:]),
		SignCount:       cred.Authenticator.SignCount,
		CloneWarning:    cred.Authenticator.CloneWarning,
		Name:            "WebAuthn",
		CreatedAt:       time.Now(),
	}
	if err := s.Store.CreatePasskey(r.Context(), pk); err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "data": map[string]any{"passkey_id": pk.ID}})
}

// PasskeyLoginBegin starts a discoverable (usernameless) assertion.
func (s *Service) PasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.Passkey.Enabled {
		s.jsonError(w, http.StatusNotFound, "passkeys are disabled")
		return
	}
	wa, err := s.webauthn()
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	options, sessionData, err := wa.BeginDiscoverableLogin()
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess := core.SessionFromRequest(r)
	b, _ := json.Marshal(sessionData)
	sess.Set(core.SessWebAuthnLogin, string(b))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "data": map[string]any{"options": options}})
}

// PasskeyLoginFinish verifies the assertion and signs the user in.
func (s *Service) PasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.Passkey.Enabled {
		s.jsonError(w, http.StatusNotFound, "passkeys are disabled")
		return
	}
	sess := core.SessionFromRequest(r)
	raw := sess.Get(core.SessWebAuthnLogin)
	if raw == "" {
		s.jsonError(w, http.StatusBadRequest, "no login in progress")
		return
	}
	var sd webauthn.SessionData
	if err := json.Unmarshal([]byte(raw), &sd); err != nil {
		s.jsonError(w, http.StatusBadRequest, "session data corrupted")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(r.Body)
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, "invalid assertion: "+err.Error())
		return
	}
	wa, err := s.webauthn()
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Discover the user: prefer userHandle, else the credential id.
	finder := func(rawID, userHandle []byte) (webauthn.User, error) {
		cid := base64.RawStdEncoding.EncodeToString(rawID)
		pk, err := s.Store.GetPasskey(r.Context(), cid)
		if err != nil {
			return nil, fmt.Errorf("unknown credential")
		}
		return s.loadWAUserByID(r, pk.UserID)
	}
	cred, err := wa.ValidateDiscoverableLogin(finder, sd, parsed)
	if err != nil {
		s.jsonError(w, http.StatusUnauthorized, "assertion failed: "+err.Error())
		return
	}
	pk, err := s.Store.GetPasskey(r.Context(), base64.RawStdEncoding.EncodeToString(cred.ID))
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, "stored credential missing")
		return
	}
	now := time.Now()
	pk.SignCount = cred.Authenticator.SignCount
	pk.CloneWarning = cred.Authenticator.CloneWarning
	pk.LastUsedAt = &now
	_ = s.Store.UpdatePasskey(r.Context(), pk)
	sess.Unset(core.SessWebAuthnLogin)
	if s.CompleteLogin == nil {
		s.jsonError(w, http.StatusInternalServerError, "login completer not wired")
		return
	}
	if err := s.CompleteLogin(w, r, sess, pk.UserID); err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sess = core.SessionFromRequest(r)
	if u, err := s.Store.GetUser(r.Context(), sess.UserID); err == nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "user": u.Username})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
}

func (s *Service) loadWAUserByID(r *http.Request, userID string) (*webauthnUser, error) {
	u, err := s.Store.GetUser(r.Context(), userID)
	if err != nil {
		return nil, err
	}
	return s.buildWAUser(r, u)
}

// PasskeyDelete removes a credential.
func (s *Service) PasskeyDelete(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.Passkey.Enabled {
		s.Responder.Error(w, r, core.WithStatus(404, fmt.Errorf("passkeys are disabled")))
		return
	}
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	u := core.UserFromRequest(r)
	if u == nil {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	form, err := core.ParseForm(r)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	pks, _ := s.Store.GetPasskeysForUser(r.Context(), u.ID)
	for _, pk := range pks {
		if pk.ID == form.String("id") {
			_ = s.Store.DeletePasskey(r.Context(), pk.ID)
			s.Responder.OK(w, r, s.Opts.HTMLPrefix+"/mfa/passkeys", "Passkey removed.", nil)
			return
		}
	}
	s.Responder.Error(w, r, core.WithStatus(404, core.ErrPasskeyNotFound))
}
