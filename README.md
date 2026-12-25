# defuse

[![CI](https://github.com/lavluda/defuse/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/lavluda/defuse/actions/workflows/test.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/lavluda/defuse.svg)](https://pkg.go.dev/github.com/lavluda/defuse)
[![Version](https://img.shields.io/github/v/tag/lavluda/defuse?label=version&sort=semver)](https://github.com/lavluda/defuse/tags)
[![Go version](https://img.shields.io/github/go-mod/go-version/lavluda/defuse)](https://github.com/lavluda/defuse/blob/main/go.mod)
[![License](https://img.shields.io/github/license/lavluda/defuse)](https://github.com/lavluda/defuse/blob/main/LICENSE)
[![Open issues](https://img.shields.io/github/issues/lavluda/defuse)](https://github.com/lavluda/defuse/issues)

**Read and write the password-based format of defuse/php-encryption v2 in Go.**

[Install](#install) · [Quick start](#quick-start) · [Format](#format) · [Not supported](#not-supported) · [License](#license)

Go support for the password-based ciphertext format of
[defuse/php-encryption](https://github.com/defuse/php-encryption) version 2.

Use it when a Go program must read or write data that a PHP program encrypts
with `Crypto::encryptWithPassword`, for example the authorization codes and
refresh tokens of `league/oauth2-server` (and so Laravel Passport) when the
encryption key is a string.

## Install

```sh
go get github.com/lavluda/defuse
```

Requires Go 1.24 or later.

## Quick start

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

There is also a [Rust version](https://github.com/lavluda/defuse-rs).

## Contributing

Bug reports and pull requests are welcome. For a large change, please
[open an issue](https://github.com/lavluda/defuse/issues) first. Run `go test ./...` before you send a pull request.

## License

[MIT](https://github.com/lavluda/defuse/blob/main/LICENSE)
