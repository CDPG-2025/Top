package services

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ClearStoredContracts removes all .bin and .json contract files from path,
// so only one contract is on disk at a time.
func ClearStoredContracts(path string) error {
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasSuffix(name, ".bin") || strings.HasSuffix(name, ".json") {
			os.Remove(filepath.Join(path, name))
		}
	}
	return nil
}

func SecureStore(contract interface{}, key []byte, path string) (string, error) {
	// 1. Marshal contract
	data, err := json.Marshal(contract)
	if err != nil {
		return "", err
	}

	// 2. Hash → Contract ID
	hash := sha256.Sum256(data)
	contractID := hex.EncodeToString(hash[:])

	// 3. AES Cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	io.ReadFull(rand.Reader, nonce)

	// 4. Encrypt
	ciphertext := gcm.Seal(nonce, nonce, data, nil)

	// 5. Write file
	file := path + contractID + ".bin"
	err = os.WriteFile(file, ciphertext, 0600)
	if err != nil {
		return "", err
	}

	return contractID, nil
}

func SecureStoreWithID(contract interface{}, key []byte, path string, contractID string) (string, error) {
	if contractID == "" {
		return "", os.ErrInvalid
	}

	data, err := json.Marshal(contract)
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
	io.ReadFull(rand.Reader, nonce)

	ciphertext := gcm.Seal(nonce, nonce, data, nil)

	file := path + contractID + ".bin"
	err = os.WriteFile(file, ciphertext, 0600)
	if err != nil {
		return "", err
	}

	return contractID, nil
}
