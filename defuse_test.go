package defuse_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/lavluda/defuse"
)

// testdata/php_vectors.json was written by defuse/php-encryption v2.4.0 with
// Crypto::encryptWithPassword. All its values are hexadecimal.
func TestDecryptPHPCiphertext(t *testing.T) {
	data, err := os.ReadFile("testdata/php_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct{ Password, Plaintext, Ciphertext string }
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) == 0 {
		t.Fatal("no vectors")
	}
	for i, v := range vectors {
		password, err := hex.DecodeString(v.Password)
		if err != nil {
			t.Fatal(err)
		}
		want, err := hex.DecodeString(v.Plaintext)
		if err != nil {
			t.Fatal(err)
		}
		got, err := defuse.Decrypt(v.Ciphertext, password)
		if err != nil || got != string(want) {
			t.Errorf("vector %d: %q, %v", i, got, err)
		}
	}
}

func TestEncryptDecrypt(t *testing.T) {
	password := []byte("an invented password")
	for _, plaintext := range []string{"", "short", strings.Repeat("long text ", 500)} {
		ciphertext, err := defuse.Encrypt(plaintext, password)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(ciphertext, "def50200") {
			t.Fatalf("header: %s", ciphertext[:8])
		}
		got, err := defuse.Decrypt(ciphertext, password)
		if err != nil || got != plaintext {
			t.Fatalf("round trip: %q, %v", got, err)
		}
	}
}

func TestDecryptRejects(t *testing.T) {
	password := []byte("an invented password")
	ciphertext, err := defuse.Encrypt("payload", password)
	if err != nil {
		t.Fatal(err)
	}
	changed := func(index int) string {
		raw, err := hex.DecodeString(ciphertext)
		if err != nil {
			t.Fatal(err)
		}
		raw[index] ^= 1
		return hex.EncodeToString(raw)
	}
	length := len(ciphertext) / 2
	for name, input := range map[string]string{
		"empty":     "",
		"not hex":   "zz",
		"truncated": ciphertext[:100],
		"header":    changed(0),
		"salt":      changed(4),
		"iv":        changed(36),
		"body":      changed(52),
		"tag":       changed(length - 1),
	} {
		if _, err := defuse.Decrypt(input, password); !errors.Is(err, defuse.ErrWrongKeyOrModified) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := defuse.Decrypt(ciphertext, []byte("another password")); !errors.Is(err, defuse.ErrWrongKeyOrModified) {
		t.Errorf("wrong password: %v", err)
	}
}
