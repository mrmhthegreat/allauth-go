package mfa

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mrmhthegreat/allauth-go/core"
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
			// The library rejects a login whose backup eligibility differs
			// from registration; synced passkeys always have it set.
			Flags: webauthn.CredentialFlags{
				BackupEligible: pks[i].BackupEligible,
				BackupState:    pks[i].BackupState,
			},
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
		s.Responder.Error(w, r, core.ErrDisabled)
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
		"title":        "Passkeys",
		"passkeys":     pks,
		"register_url": s.Opts.HTMLPrefix + "/mfa/passkeys/register",
		"delete_url":   s.Opts.HTMLPrefix + "/mfa/passkeys/delete",
		"account_url":  s.Opts.HTMLPrefix + "/user",
	})
}

// ceremony runs the checks shared by the four ceremony endpoints, which speak JSON
// under both mounts (the embedded pages call them with fetch).
func (s *Service) ceremony(w http.ResponseWriter, r *http.Request) (*webauthn.WebAuthn, bool) {
	if !s.Opts.Passkey.Enabled {
		s.jsonError(w, http.StatusNotFound, "passkeys are disabled")
		return nil, false
	}
	if err := core.CSRFVerify(r); err != nil {
		s.jsonError(w, http.StatusForbidden, "csrf verification failed")
		return nil, false
	}
	wa, err := s.webauthn()
	if err != nil {
		s.internalError(w, err)
		return nil, false
	}
	return wa, true
}

func (s *Service) internalError(w http.ResponseWriter, err error) {
	log.Printf("allauth: passkey: %v", err)
	s.jsonError(w, http.StatusInternalServerError, "something went wrong")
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
	wa, ok := s.ceremony(w, r)
	if !ok {
		return
	}
	u := core.UserFromRequest(r)
	if u == nil {
		s.jsonError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	wu, err := s.buildWAUser(r, u)
	if err != nil {
		s.internalError(w, err)
		return
	}
	options, sessionData, err := wa.BeginRegistration(wu,
		// Login is usernameless, which needs a discoverable credential.
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(webauthn.Credentials(wu.creds).CredentialDescriptors()))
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
	wa, ok := s.ceremony(w, r)
	if !ok {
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
	sess.Unset(core.SessWebAuthnReg) // challenges are single-use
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
	wu, err := s.buildWAUser(r, u)
	if err != nil {
		s.internalError(w, err)
		return
	}
	cred, err := wa.CreateCredential(wu, sd, parsed)
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, "registration failed: "+err.Error())
		return
	}
	pk := &core.Passkey{
		ID:              core.GenerateToken(16),
		UserID:          u.ID,
		CredentialID:    base64.RawStdEncoding.EncodeToString(cred.ID),
		PublicKey:       cred.PublicKey,
		AttestationType: cred.AttestationType,
		AAGUID:          base64.RawStdEncoding.EncodeToString(cred.Authenticator.AAGUID[:]),
		SignCount:       cred.Authenticator.SignCount,
		CloneWarning:    cred.Authenticator.CloneWarning,
		BackupEligible:  cred.Flags.BackupEligible,
		BackupState:     cred.Flags.BackupState,
		Name:            passkeyName(r),
		CreatedAt:       time.Now(),
	}
	if err := s.Store.CreatePasskey(r.Context(), pk); err != nil {
		s.internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "data": map[string]any{"passkey_id": pk.ID}})
}

// passkeyName reads the optional ?name= label; the body is the attestation.
func passkeyName(r *http.Request) string {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		return "Passkey"
	}
	if rs := []rune(name); len(rs) > 60 {
		name = string(rs[:60])
	}
	return name
}

// PasskeyLoginBegin starts a discoverable (usernameless) assertion.
func (s *Service) PasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	wa, ok := s.ceremony(w, r)
	if !ok {
		return
	}
	options, sessionData, err := wa.BeginDiscoverableLogin(
		// A passkey replaces password and second factor, so the device must
		// verify the user (PIN, biometrics), not just their presence.
		webauthn.WithUserVerification(protocol.VerificationRequired))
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
	wa, ok := s.ceremony(w, r)
	if !ok {
		return
	}
	sess := core.SessionFromRequest(r)
	raw := sess.Get(core.SessWebAuthnLogin)
	if raw == "" {
		s.jsonError(w, http.StatusBadRequest, "no login in progress")
		return
	}
	sess.Unset(core.SessWebAuthnLogin) // challenges are single-use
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
	pk.BackupState = cred.Flags.BackupState
	pk.LastUsedAt = &now
	_ = s.Store.UpdatePasskey(r.Context(), pk)
	res, err := s.completeLogin(w, r, sess, pk.UserID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	u, err := s.Store.GetUser(r.Context(), pk.UserID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": "ok", "user": s.UserPayload(r.Context(), u), "redirect": res.Redirect,
	})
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
		s.Responder.Error(w, r, core.ErrDisabled)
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
