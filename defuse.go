// Package defuse reads and writes the password-based ciphertext format of the
// PHP library defuse/php-encryption, version 2.
//
// It is compatible with Crypto::encryptWithPassword and
// Crypto::decryptWithPassword in their default (hexadecimal) form. That is the
// format which league/oauth2-server, and so Laravel Passport, uses for
// authorization codes and refresh tokens when the encryption key is a string.
package defuse

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

const (
	saltSize   = 32
	ivSize     = 16
	macSize    = sha256.Size
	keySize    = 32
	iterations = 100_000

	encryptionInfo     = "DefusePHP|V2|KeyForEncryption"
	authenticationInfo = "DefusePHP|V2|KeyForAuthentication"
)

var header = []byte{0xDE, 0xF5, 0x02, 0x00}

// ErrWrongKeyOrModified reports a ciphertext that is malformed or was changed,
// or a wrong password. It matches PHP's WrongKeyOrModifiedCiphertextException.
var ErrWrongKeyOrModified = errors.New("the ciphertext is malformed or was modified, or the key is wrong")

// Encrypt encrypts plaintext with password and returns hexadecimal text.
func Encrypt(plaintext string, password []byte) (string, error) {
	random := make([]byte, saltSize+ivSize)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	salt, iv := random[:saltSize], random[saltSize:]

	authKey, encKey, err := deriveKeys(password, salt)
	if err != nil {
		return "", err
	}
	body := []byte(plaintext)
	if err := applyCTR(encKey, iv, body); err != nil {
		return "", err
	}

	message := make([]byte, 0, len(header)+len(random)+len(body)+macSize)
	message = append(message, header...)
	message = append(message, random...)
	message = append(message, body...)

	return hex.EncodeToString(sign(authKey, message, message)), nil
}

// Decrypt decrypts hexadecimal ciphertext with password.
func Decrypt(ciphertext string, password []byte) (string, error) {
	raw, err := hex.DecodeString(ciphertext)
	if err != nil || len(raw) < len(header)+saltSize+ivSize+macSize || !bytes.HasPrefix(raw, header) {
		return "", ErrWrongKeyOrModified
	}

	message, tag := raw[:len(raw)-macSize], raw[len(raw)-macSize:]
	rest := message[len(header):]
	salt, iv, body := rest[:saltSize], rest[saltSize:saltSize+ivSize], rest[saltSize+ivSize:]

	authKey, encKey, err := deriveKeys(password, salt)
	if err != nil {
		return "", err
	}
	if !hmac.Equal(sign(authKey, message, nil), tag) {
		return "", ErrWrongKeyOrModified
	}

	plain := bytes.Clone(body)
	if err := applyCTR(encKey, iv, plain); err != nil {
		return "", err
	}
	return string(plain), nil
}

// deriveKeys is KeyOrPassword::deriveKeys for a password.
func deriveKeys(password, salt []byte) (authKey, encKey []byte, err error) {
	prehash := sha256.Sum256(password)
	prekey, err := pbkdf2.Key(sha256.New, string(prehash[:]), salt, iterations, keySize)
	if err != nil {
		return nil, nil, err
	}
	if authKey, err = hkdf.Key(sha256.New, prekey, salt, authenticationInfo, keySize); err != nil {
		return nil, nil, err
	}
	if encKey, err = hkdf.Key(sha256.New, prekey, salt, encryptionInfo, keySize); err != nil {
		return nil, nil, err
	}
	return authKey, encKey, nil
}

// sign appends the HMAC-SHA256 of message to dst.
func sign(key, message, dst []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return mac.Sum(dst)
}

func applyCTR(key, iv, data []byte) error {
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	cipher.NewCTR(block, iv).XORKeyStream(data, data)
	return nil
}
