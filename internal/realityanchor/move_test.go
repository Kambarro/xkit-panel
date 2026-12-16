package realityanchor

import (
	"crypto/ecdh"
	"encoding/base64"
	"testing"
)

func TestMoveAnchor(t *testing.T) {
	k, e := ecdh.X25519().NewPrivateKey(make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	enc := base64.RawURLEncoding.EncodeToString
	t.Setenv("XKIT_REALITY_PUB", "new")
	t.Setenv("XKIT_REALITY_SID", "ffff")
	s := (&API{}).subscriptionSettings([]byte(`{}`), map[string]any{"realitySettings": map[string]any{"privateKey": enc(k.Bytes()), "shortIds": []any{"abcd"}, "serverNames": []any{"same.test"}}})
	if s["realityPub"] != enc(k.PublicKey().Bytes()) || s["realitySid"] != "abcd" {
		t.Fatal("wrong key after move")
	}
}
