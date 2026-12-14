package utils

import (
	"bytes"
	"crypto/aes"
	"testing"
)

func TestEncryptDecryptAES(t *testing.T) {
	keys := [][]byte{
		[]byte("0123456789abcdef"),
		[]byte("0123456789abcdef0123456789abcdef"),
	}
	plain := []byte("cotunnel-control-plane-handshake-payload-1234567890")

	for _, key := range keys {
		ct1, err := EncryptAES(key, plain)
		if err != nil {
			t.Fatalf("EncryptAES #1: %v", err)
		}
		ct2, err := EncryptAES(key, plain)
		if err != nil {
			t.Fatalf("EncryptAES #2: %v", err)
		}
		if len(ct1) != aes.BlockSize+len(plain) {
			t.Fatalf("ct len = %d, want %d", len(ct1), aes.BlockSize+len(plain))
		}
		if bytes.Equal(ct1[:aes.BlockSize], ct2[:aes.BlockSize]) {
			t.Fatalf("expected distinct random IVs across calls")
		}
		dec, err := DecryptAES(key, append([]byte(nil), ct1...))
		if err != nil || !bytes.Equal(dec, plain) {
			t.Fatalf("DecryptAES = (%q, %v), want %q", dec, err, plain)
		}

		block, err := aes.NewCipher(key)
		if err != nil {
			t.Fatalf("aes.NewCipher: %v", err)
		}
		buf, err := EncryptAESBlock(block, make([]byte, 0, aes.BlockSize+len(plain)), plain)
		if err != nil {
			t.Fatalf("EncryptAESBlock: %v", err)
		}
		decBlock, err := DecryptAESBlock(block, buf)
		if err != nil || !bytes.Equal(decBlock, plain) {
			t.Fatalf("DecryptAESBlock = (%q, %v), want %q", decBlock, err, plain)
		}
	}

	if _, err := DecryptAES([]byte("0123456789abcdef"), []byte{1, 2, 3}); err == nil {
		t.Fatalf("expected error on short ciphertext")
	}
}

func benchmarkAES(b *testing.B, size int, encrypt bool) {
	key := bytes.Repeat([]byte{0x42}, 32)
	plain := bytes.Repeat([]byte("A"), size)
	b.SetBytes(int64(size))
	b.ReportAllocs()
	if encrypt {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if out, err := EncryptAES(key, plain); err != nil || len(out) == 0 {
				b.Fatal(err)
			}
		}
		return
	}
	ct, err := EncryptAES(key, plain)
	if err != nil {
		b.Fatal(err)
	}
	work := make([]byte, len(ct))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		copy(work, ct)
		if dec, err := DecryptAES(key, work); err != nil || len(dec) != size {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncryptAES_64B(b *testing.B) { benchmarkAES(b, 64, true) }
func BenchmarkEncryptAES_4KB(b *testing.B) { benchmarkAES(b, 4096, true) }
func BenchmarkDecryptAES_64B(b *testing.B) { benchmarkAES(b, 64, false) }
func BenchmarkDecryptAES_4KB(b *testing.B) { benchmarkAES(b, 4096, false) }
