# defuse

Go support for the password-based ciphertext format of
[defuse/php-encryption](https://github.com/defuse/php-encryption) version 2.

Use it when a Go program must read or write data that a PHP program encrypts
with `Crypto::encryptWithPassword`, for example the authorization codes and
refresh tokens of `league/oauth2-server` (and so Laravel Passport) when the
encryption key is a string.

```go
ciphertext, err := defuse.Encrypt("secret message", []byte(password))
plaintext, err := defuse.Decrypt(ciphertext, []byte(password))
```

`Decrypt` returns `defuse.ErrWrongKeyOrModified` for a wrong password and for a
malformed or changed ciphertext.

## Format

Hexadecimal text of `DE F5 02 00 | salt (32) | IV (16) | ciphertext | HMAC (32)`.
PBKDF2-SHA256 (100,000 rounds) over the SHA-256 of the password gives a key that
HKDF-SHA256 splits into an AES-256-CTR key and an HMAC-SHA256 key.

## Not supported

- Defuse `Key` objects (`Crypto::encrypt` and `Crypto::decrypt`)
- Raw binary output
- File encryption

This is not an official defuse project and it has had no security audit. For new
data that no PHP program must read, use a normal Go encryption API.

Requires Go 1.24 or later.
