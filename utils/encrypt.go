package utils

import (
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"errors"
	"io"
)

var errShortCiphertext = errors.New("Ciphertext block size is too short!")

// EncryptAESBlock appends a random 16-byte IV and AES-CFB ciphertext of s to dst.
func EncryptAESBlock(block cipher.Block, dst, s []byte) ([]byte, error) {
	need := aes.BlockSize + len(s)
	off := len(dst)
	total := off + need
	if cap(dst) < total {
		grown := make([]byte, total)
		copy(grown, dst)
		dst = grown
	} else {
		dst = dst[:total]
	}

	iv := dst[off : off+aes.BlockSize]
	if _, err := io.ReadFull(crand.Reader, iv); err != nil {
		return nil, err
	}

	cipher.NewCFBEncrypter(block, iv).XORKeyStream(dst[off+aes.BlockSize:], s)
	return dst, nil
}

// DecryptAESBlock decrypts [16-byte IV][ciphertext] in-place using a precomputed cipher.Block.
func DecryptAESBlock(block cipher.Block, s []byte) ([]byte, error) {
	if len(s) < aes.BlockSize {
		return nil, errShortCiphertext
	}

	iv := s[:aes.BlockSize]
	payload := s[aes.BlockSize:]
	cipher.NewCFBDecrypter(block, iv).XORKeyStream(payload, payload)
	return payload, nil
}

func EncryptAES(key []byte, s []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return EncryptAESBlock(block, nil, s)
}

func DecryptAES(key []byte, s []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return DecryptAESBlock(block, s)
}
