# e2etools

An opinionated repertoire of tools for building end-to-end encrypted systems in Go.

`e2etools` is a small collection of packages that try to make a specific style of crypto code easier to write:

- keep secrets and key material in compact, serializable structures,
- support ring-based key workflows,
- provide simple encoding/decoding helpers,
- make it easy to move between raw bytes and transport-friendly hex,
- favor clear, direct APIs over abstract frameworks.

The library is organized around a few focused packages:

- `encops` — helpers for encoding, decoding, and parsing collections
- `gcmops` — AES-GCM encryption/decryption helpers
- `keyops` — key derivation and secret handling utilities
- `otpops` — HOTP/TOTP generation helpers
- `secops` — encapsulated secrets and ML-KEM key rings
- `sigops` — ed25519 signature key rings

## Vision

The goal of `e2etools` is to make secure workflows feel less awkward in Go.

Instead of handling everything as one-off bytes and ad hoc helper functions, the package encourages a repeatable pattern:

1. generate or derive key material,
2. serialize it in a stable format,
3. encrypt or sign data using a ring of keys,
4. verify or decapsulate on the other end,
5. keep the plaintext secret out of transport formats.

The design is opinionated on purpose. It favors fixed-size key rings and simple hex encoding so the data is easy to store, copy, and ship around without guessing how it should be structured.

## Packages

### `encops`

Utilities for working with collections of byte slices.

Common use cases:

- encode many values to hex
- decode many values from hex
- parse decoded bytes into concrete types

Typical helpers:

- `EncodeAll`
- `DecodeAll`
- `ParseAll`

### `gcmops`

AES-GCM helpers for authenticated encryption.

This package centers around:

- `createGCMAEAD`
- `Encrypt`
- `Decrypt`
- `Ciphertext`

The `Ciphertext` type wraps encrypted bytes plus KDF salt and provides hex serialization helpers.

### `keyops`

Key derivation and secret-to-key workflows.

This package includes:

- `KeyGenerator`
- `Derive`
- `NewKey`
- `Encrypt`
- `Decrypt`
- `SaltGenerator`
- `UNIX_SECONDS_SALT_GENERATOR`

It also defines `ErrNilCiphertext`.

The package uses HKDF with SHA-512 for derivation.

### `otpops`

One-time-password helpers for HOTP and TOTP.

Included pieces:

- `GenerateHOTPKey`
- `GenerateTOTPKey`
- `dynamicTruncation`
- `DEFAULT_TOTP_X`
- `DEFAULT_TOTP_T0`
- `DEFAULT_HOTP_HASH_FUNCTION`

This package provides a compact way to generate OTP codes from shared secrets.

### `secops`

Encapsulated secret transport using ML-KEM key rings.

Included types and functions:

- `EncapsulatedSecret`
- `NewEncapsulatedSecret`
- `PrivateKeyRing`
- `NewPrivateKeyRing`
- `PublicKeyRing`
- `Encapsulate`
- `DecapsulateSecret`
- `ToHex`
- `LoadHex`

This package stores:

- the plaintext secret,
- the ciphertext,
- a SHA-512 hash of the secret for verification.

### `sigops`

Signature key ring helpers built around ed25519.

Included types and functions:

- `NewKeyRings`
- `PrivateKeyRing`
- `PublicKeyRing`
- `Signature`
- `Sign`
- `Verify`
- `SignHex`
- `VerifyHex`
- `ToHex`
- `LoadHex`

This package generates 10 keypairs and treats them as a ring.

## API overview

## `encops`

### `EncodeAll`
Encodes a slice of byte slices with the provided encoder.

### `DecodeAll`
Decodes a slice of encoded strings with the provided decoder.

### `ParseAll`
Parses a slice of byte slices into typed values with a constructor.

Example pattern:

```go
encoded := encops.EncodeAll(data, hex.EncodeToString)
decoded, err := encops.DecodeAll(encoded, hex.DecodeString)
items, err := encops.ParseAll(decoded, someConstructor)
```

## `gcmops`

### `Ciphertext`
Represents encrypted payload data plus the KDF salt used to derive the key.

Expected helpers:

- `NewCiphertext`
- `Encrypted`
- `KDFSalt`
- `ToHex`

### `Encrypt` / `Decrypt`
Encrypts plaintext with a key and decrypts it back.

Example pattern:

```go
ct, err := gcmops.Encrypt(key, plaintext)
if err != nil {
	return err
}

pt, err := gcmops.Decrypt(key, ct)
if err != nil {
	return err
}
```

## `keyops`

### `KeyGenerator`
Derives keys from secrets using HKDF-SHA-512.

### `Derive`
Produces a key from input material and salt.

### `NewKey`
Creates a new key value.

### `Encrypt` / `Decrypt`
Convenience helpers for encrypting with derived keys.

### `SaltGenerator`
A type for generating salts.

### `UNIX_SECONDS_SALT_GENERATOR`
A salt generator that uses Unix seconds.

Example:

```go
kg := keyops.KeyGenerator{}
key, err := kg.Derive(secret, salt)
if err != nil {
	return err
}
```

## `otpops`

### `GenerateHOTPKey`
Generates an HOTP value from a secret and moving factor.

### `GenerateTOTPKey`
Generates a TOTP value from a secret and current time.

Example:

```go
code := otpops.GenerateTOTPKey(secret, time.Now().Unix(), 6, sha1.New)
```

## `secops`

### `EncapsulatedSecret`
Bundles:

- the plaintext secret,
- the ciphertext,
- a hash of the secret.

### `NewEncapsulatedSecret`
Creates a verified encapsulated secret object.

### `PrivateKeyRing`
A fixed-size ring of 10 ML-KEM decapsulation keys.

### `PublicKeyRing`
A fixed-size ring of 10 ML-KEM encapsulation keys.

### `NewPrivateKeyRing`
Generates a fresh private ring.

### `PublicKeyRing()`
Derives the public ring from the private ring.

### `Encapsulate`
Randomly chooses one public key, encapsulates a secret, and returns the wrapped secret.

### `DecapsulateSecret`
Tries all private keys until one produces a matching secret.

### `ToHex` / `LoadHex`
Serialize and restore rings and encapsulated secrets.

## `sigops`

### `NewKeyRings`
Generates matching public and private key rings.

### `PrivateKeyRing`
Holds 10 ed25519 private keys.

### `PublicKeyRing`
Holds 10 ed25519 public keys.

### `Signature`
Holds 10 signatures, one per key slot.

### `Sign`
Signs a message with every private key.

### `Verify`
Checks all signatures against all public keys.

### `SignHex` / `VerifyHex`
Hex-friendly signing and verification helpers.

## Examples

## 1. Generate and use a signature ring

```go
pubs, privs, err := sigops.NewKeyRings()
if err != nil {
	panic(err)
}

msg := []byte("hello world")

sig, err := privs.Sign(msg)
if err != nil {
	panic(err)
}

ok := pubs.Verify(msg, sig)
if !ok {
	panic("signature verification failed")
}
```

## 2. Serialize a signature to hex

```go
sig, err := privs.Sign([]byte("payload"))
if err != nil {
	panic(err)
}

enc, err := sig.ToHex("|")
if err != nil {
	panic(err)
}

// enc is a separator-delimited hex string
```

## 3. Encapsulate and decapsulate a secret

```go
privs, err := secops.NewPrivateKeyRing()
if err != nil {
	panic(err)
}

pubs := privs.PublicKeyRing()

wrapped, err := pubs.Encapsulate()
if err != nil {
	panic(err)
}

secret, err := privs.DecapsulateSecret(wrapped)
if err != nil {
	panic(err)
}

_ = secret
```

## 4. Store an encapsulated secret as hex

```go
enc := wrapped.ToHex(":")

var restored secops.EncapsulatedSecret
if err := restored.LoadHex(enc, ":"); err != nil {
	panic(err)
}
```

## 5. Derive a key and encrypt data

```go
kg := keyops.KeyGenerator{}

key, err := kg.Derive([]byte("my master secret"), []byte("salt"))
if err != nil {
	panic(err)
}

ct, err := gcmops.Encrypt(key, []byte("top secret"))
if err != nil {
	panic(err)
}

pt, err := gcmops.Decrypt(key, ct)
if err != nil {
	panic(err)
}

_ = pt
```

## 6. Generate a TOTP code

```go
code := otpops.GenerateTOTPKey(
	[]byte("shared secret"),
	time.Now().Unix(),
	6,
	sha1.New,
)
```

## Notes

- Several structures use fixed-size rings of 10 entries.
- Hex serialization is a core transport format throughout the library.
- Many helpers return typed errors for malformed input or missing data.
- The package is designed around practical workflows, not generalized crypto abstraction layers.

## Status

This package is best thought of as a utility toolkit for experimentation, protocol prototyping, and opinionated crypto workflows in Go.
```

If you want, I can also turn this into a polished README with badges, install instructions, and per-package code blocks.
