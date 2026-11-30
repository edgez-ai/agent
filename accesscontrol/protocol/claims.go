// Package edgeaccess defines the signed cloud-to-edge access envelope.
package edgeaccess

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

const Header = "X-Edgez-Access"

type Claims struct {
	BasePath string   `json:"basePath,omitempty"`
	Domain   string   `json:"domain,omitempty"`
	Public   bool     `json:"public,omitempty"`
	Visitor  string   `json:"visitor,omitempty"`
	Actor    string   `json:"actor"`
	Teams    []string `json:"teams,omitempty"`
	Audience string   `json:"aud"`
	Method   string   `json:"method"`
	URI      string   `json:"uri"`
	ClientIP string   `json:"ip,omitempty"`
	HTTPS    bool     `json:"https"`
	Expires  int64    `json:"exp"`
	Nonce    string   `json:"nonce"`
}

type Signer interface {
	CreateAccessSignature(string) (string, error)
}

func Sign(c Claims, signer Signer) (string, error) {
	nonce := make([]byte, 24)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	c.Nonce = base64.RawURLEncoding.EncodeToString(nonce)
	c.Expires = time.Now().Add(time.Minute).Unix()
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	sig, err := signer.CreateAccessSignature(encoded)
	if err != nil {
		return "", err
	}
	return encoded + "." + sig, nil
}

func PublicKey(encoded string) (*ecdsa.PublicKey, error) {
	b, err := hex.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKIXPublicKey(b)
	if err != nil {
		return nil, err
	}
	pub, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("expected ECDSA public key")
	}
	return pub, nil
}

// Verify binds the identity to this edge, HTTP method and complete request URI.
// The caller must additionally reject nonce reuse for the envelope lifetime.
func Verify(token string, pub *ecdsa.PublicKey, audience string, r *http.Request, now time.Time) (Claims, error) {
	var c Claims
	if len(token) > 16384 || pub == nil {
		return c, errors.New("invalid access envelope")
	}
	var payload, signature string
	for i, ch := range token {
		if ch == '.' {
			payload, signature = token[:i], token[i+1:]
			break
		}
	}
	sig, err := base64.RawURLEncoding.DecodeString(signature)
	hash := sha256.Sum256([]byte(payload))
	if err != nil || !ecdsa.VerifyASN1(pub, hash[:], sig) {
		return c, errors.New("invalid access signature")
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return c, err
	}
	if err = json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if c.Actor == "" || c.Nonce == "" || audience == "" || c.Audience != audience || c.Method != r.Method || c.URI != r.URL.RequestURI() || c.Expires <= now.Unix() || c.Expires > now.Add(time.Minute+5*time.Second).Unix() {
		return Claims{}, errors.New("expired or mismatched access envelope")
	}
	return c, nil
}
