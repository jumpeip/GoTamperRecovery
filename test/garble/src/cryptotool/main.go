package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
)

const secretLabel = "cryptotool-demo-key"

func deriveKey(pass string) []byte {
	h := sha256.Sum256([]byte(secretLabel + pass))
	return h[:]
}

func seal(key, plain []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func main() {
	msg := "hello from cryptotool"
	if len(os.Args) > 1 {
		msg = os.Args[1]
	}
	ct, err := seal(deriveKey("pw"), []byte(msg))
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(hex.EncodeToString(ct))
}
