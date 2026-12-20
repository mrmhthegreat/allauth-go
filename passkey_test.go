package allauth_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mrmhthegreat/allauth-go/core"
	"github.com/mrmhthegreat/allauth-go/internal/testutil"
)

// softKey is a minimal software authenticator ("none" attestation, ES256).
type softKey struct {
	priv       *ecdsa.PrivateKey
	id         []byte
	userHandle string
	flags      byte // UP=1 UV=4 BE=8 BS=16
}

const synced = 0x01 | 0x04 | 0x08 | 0x10 // what iCloud Keychain or Google report

var b64 = base64.RawURLEncoding

func cborBytes(b []byte) []byte { // byte string, 16-bit length
	return append([]byte{0x59, byte(len(b) >> 8), byte(len(b))}, b...)
}

func cborText(s string) []byte { return append([]byte{0x60 | byte(len(s))}, s...) }

func (k *softKey) authData(flags byte, attested []byte) []byte {
	rp := sha256.Sum256([]byte("app.example"))
	out := append(rp[:], flags)
	out = binary.BigEndian.AppendUint32(out, 0)
	return append(out, attested...)
}

func clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": "http://app.example"})
	return b
}

type ceremonyOptions struct {
	Data struct {
		Options struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
				User      struct {
					ID string `json:"id"`
				} `json:"user"`
				UserVerification       string `json:"userVerification"`
				AuthenticatorSelection struct {
					ResidentKey string `json:"residentKey"`
				} `json:"authenticatorSelection"`
			} `json:"publicKey"`
		} `json:"options"`
	} `json:"data"`
}

func begin(t *testing.T, h *testutil.Harness, path string) ceremonyOptions {
	t.Helper()
	resp := h.JSONPost(path, `{}`)
	defer resp.Body.Close()
	require.Equal(t, 200, resp.StatusCode)
	var o ceremonyOptions
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&o))
	return o
}

func (k *softKey) register(t *testing.T, h *testutil.Harness) *http.Response {
	t.Helper()
	pk := begin(t, h, "/mfa/passkeys/register/begin").Data.Options.PublicKey
	assert.Equal(t, "required", pk.AuthenticatorSelection.ResidentKey, "usernameless login needs a discoverable credential")
	k.userHandle = pk.User.ID
	k.priv, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k.id = make([]byte, 32)
	_, _ = rand.Read(k.id)

	x, y := k.priv.X.FillBytes(make([]byte, 32)), k.priv.Y.FillBytes(make([]byte, 32))
	// COSE_Key {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
	cose := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, x...)
	cose = append(append(cose, 0x22, 0x58, 0x20), y...)
	attested := append(make([]byte, 16), 0, byte(len(k.id)))
	attested = append(append(attested, k.id...), cose...)

	att := append([]byte{0xa3}, cborText("fmt")...)
	att = append(append(att, cborText("none")...), cborText("attStmt")...)
	att = append(append(att, 0xa0), cborText("authData")...)
	att = append(att, cborBytes(k.authData(k.flags|0x40, attested))...)

	body, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(clientData("webauthn.create", pk.Challenge)),
			"attestationObject": b64.EncodeToString(att),
		},
	})
	return h.JSONPost("/mfa/passkeys/register/finish?name=Laptop", string(body))
}

func (k *softKey) assertion(challenge string, flags byte) string {
	cd := clientData("webauthn.get", challenge)
	ad := k.authData(flags, nil)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	body, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
			"signature": b64.EncodeToString(sig), "userHandle": k.userHandle,
		},
	})
	return string(body)
}

func TestPasskeyRegisterAndLogin(t *testing.T) {
	for name, flags := range map[string]byte{"device-bound": 0x01 | 0x04, "synced": synced} {
		t.Run(name, func(t *testing.T) {
			h := testutil.New()
			defer h.Close()
			h.Signup("pkuser", "pk@example.com", "correct-horse-1")
			key := &softKey{flags: flags}
			require.Equal(t, 200, statusOf(key.register(t, h)))

			// The password alone now leads to the second factor.
			freshBrowser(h)
			body := decode(t, h.Login("pkuser", "correct-horse-1"))
			assert.True(t, body.MFARequired)
			assert.Equal(t, []string{"passkey"}, body.Methods)
			assert.Contains(t, readAllBody(h.Do("GET", h.HTMLURL("/mfa/authenticate"), "", "")), "Use a passkey")

			opts := begin(t, h, "/mfa/passkeys/login/begin").Data.Options.PublicKey
			assert.Equal(t, "required", opts.UserVerification)
			assertion := key.assertion(opts.Challenge, flags)
			resp := h.JSONPost("/mfa/passkeys/login/finish", assertion)
			require.Equal(t, 200, resp.StatusCode, readAllBody(resp))
			assert.Equal(t, "pkuser", whoami(t, h).Username)

			// Replaying the same assertion fails: the challenge is spent.
			freshBrowser(h)
			begin(t, h, "/mfa/passkeys/login/begin")
			assert.Equal(t, 401, statusOf(h.JSONPost("/mfa/passkeys/login/finish", assertion)))
			assert.Equal(t, 400, statusOf(h.JSONPost("/mfa/passkeys/login/finish", assertion)), "failed attempt burns the challenge")
		})
	}
}

func TestPasskeyLoginNeedsUserVerification(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("pkuser", "pk@example.com", "correct-horse-1")
	key := &softKey{flags: 0x01 | 0x04}
	require.Equal(t, 200, statusOf(key.register(t, h)))
	freshBrowser(h)
	challenge := begin(t, h, "/mfa/passkeys/login/begin").Data.Options.PublicKey.Challenge
	assert.Equal(t, 401, statusOf(h.JSONPost("/mfa/passkeys/login/finish", key.assertion(challenge, 0x01))),
		"presence alone must not replace password and second factor")
}

func TestPasskeyBrowserRoutesNeedCSRF(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("pkuser", "pk@example.com", "correct-horse-1")
	assert.Equal(t, 403, statusOf(h.Do("POST", h.HTMLURL("/mfa/passkeys/register/begin"), "application/json", "{}")))
}

func TestForceMFASendsUsersToSetup(t *testing.T) {
	h := testutil.New(func(o *core.Options) { o.MFA.ForceMFA = true })
	defer h.Close()
	h.Signup("forced", "forced@example.com", "correct-horse-1")
	resp := h.FormPost(h.HTMLURL("/login"), h.HTMLURL("/login"), map[string][]string{"login": {"forced"}, "password": {"correct-horse-1"}})
	assert.Equal(t, "/accounts/mfa/totp/setup", resp.Header.Get("Location"))
	enrollTOTP(t, h)
	assert.Contains(t, readAllBody(h.Do("GET", h.HTMLURL("/mfa/totp/setup"), "", "")), "Turn off")
	assert.Contains(t, readAllBody(h.Do("GET", h.HTMLURL("/user"), "", "")), "forced@example.com")
}
