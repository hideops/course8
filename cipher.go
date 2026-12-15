package main

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
)

func fileCipher(algorithm, key string) (cipher.AEAD, error) {
	k, e := hex.DecodeString(key)
	if e != nil {
		return nil, e
	}
	var b cipher.Block
	switch algorithm {
	case "1", "camellia":
		b, e = NewCamellia(k)
	case "2", "twofish":
		b, e = NewTwofish(k)
	default:
		return nil, errors.New("неизвестный алгоритм")
	}
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(b)
}
func encryptFile(a cipher.AEAD, data []byte) ([]byte, error) {
	n := make([]byte, a.NonceSize())
	if _, e := rand.Read(n); e != nil {
		return nil, e
	}
	return a.Seal(n, n, data, nil), nil
}
func decryptFile(a cipher.AEAD, data []byte) ([]byte, error) {
	n := a.NonceSize()
	if len(data) < n {
		return nil, errors.New("поврежденный файл")
	}
	return a.Open(nil, data[:n], data[n:], nil)
}
