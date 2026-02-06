package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"io"
	"testing"

	"golang.org/x/crypto/scrypt"
)

func TestDecryptStringRoundTrip(t *testing.T) {
	password := []byte("test-password")
	plaintext := "hello-world"

	enc, err := encryptForTest(plaintext, password)
	if err != nil {
		t.Fatalf("encryptForTest: %v", err)
	}

	got, err := decryptString(encVersion+enc, password)
	if err != nil {
		t.Fatalf("decryptString: %v", err)
	}
	if got != plaintext {
		t.Fatalf("got %q, want %q", got, plaintext)
	}
}

func TestDecryptStringWrongPassword(t *testing.T) {
	password := []byte("test-password")
	plaintext := "hello-world"

	enc, err := encryptForTest(plaintext, password)
	if err != nil {
		t.Fatalf("encryptForTest: %v", err)
	}

	if _, err := decryptString(encVersion+enc, []byte("wrong")); err == nil {
		t.Fatalf("expected error with wrong password")
	}
}

func TestApplyEncryptedCredsRequiresAccessAndSecret(t *testing.T) {
	cfg := AppConfig{
		AWS: AWSConfig{
			SessionTokenEnc: "v1:dummy",
		},
	}

	if err := applyEncryptedCreds(&cfg); err == nil {
		t.Fatalf("expected error when session token is set without access/secret")
	}
}

func encryptForTest(plaintext string, password []byte) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	key, err := scrypt.Key(password, salt, scryptN, scryptR, scryptP, keyLen)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nil, nonce, []byte(plaintext), nil)

	blob := make([]byte, 0, len(salt)+len(nonce)+len(ciphertext))
	blob = append(blob, salt...)
	blob = append(blob, nonce...)
	blob = append(blob, ciphertext...)

	return base64.StdEncoding.EncodeToString(blob), nil
}
