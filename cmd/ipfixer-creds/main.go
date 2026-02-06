package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/scrypt"
	"golang.org/x/term"
)

const (
	saltLen = 16
	keyLen  = 32

	scryptN = 32768
	scryptR = 8
	scryptP = 1
)

func main() {
	accessKey := flag.String("key", "", "AWS access key ID to encrypt")
	secretKey := flag.String("token", "", "AWS secret access key to encrypt")
	sessionToken := flag.String("session-token", "", "AWS session token to encrypt (optional)")
	versionFlag := flag.Bool("version", false, "Print version and exit.")
	flag.Parse()
	if *versionFlag {
		fmt.Println(version)
		return
	}

	if *accessKey == "" || *secretKey == "" {
		_, _ = fmt.Fprintln(os.Stderr, "usage: ipfixer-creds -key <access_key_id> -token <secret_access_key>")
		os.Exit(2)
	}

	password, err := promptPassword()
	if err != nil {
		fatal(err)
	}

	encAccessKey, err := encryptString(*accessKey, password)
	if err != nil {
		fatal(err)
	}
	encSecretKey, err := encryptString(*secretKey, password)
	if err != nil {
		fatal(err)
	}

	fmt.Printf("aws:\n  access_key_encrypted: %q\n  secret_key_encrypted: %q\n", "v1:"+encAccessKey, "v1:"+encSecretKey)
	if *sessionToken != "" {
		encSessionToken, err := encryptString(*sessionToken, password)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("  session_token_encrypted: %q\n", "v1:"+encSessionToken)
	}
}

func promptPassword() ([]byte, error) {
	_, _ = fmt.Fprint(os.Stderr, "Password: ")
	p1, err := readPassword()
	if err != nil {
		return nil, err
	}
	if len(p1) == 0 {
		return nil, errors.New("password cannot be empty")
	}

	_, _ = fmt.Fprint(os.Stderr, "Confirm password: ")
	p2, err := readPassword()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(p1, p2) {
		return nil, errors.New("passwords do not match")
	}

	return p1, nil
}

func readPassword() ([]byte, error) {
	p, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = fmt.Fprintln(os.Stderr)
	return p, err
}

func encryptString(plaintext string, password []byte) (string, error) {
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

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

var version = "dev"
