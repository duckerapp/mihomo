package age_test

import (
	"bytes"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/component/age"
)

func TestAge(t *testing.T) {
	testCases := []struct {
		name string
		gen  func() (string, string, error)
	}{
		{"X25519", age.GenX25519KeyPair},
		{"MLKEM768X25519", age.GenHybridKeyPair},
	}
	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			secretKey, publicKey, err := tc.gen()
			if err != nil {
				t.Fatal(err)
			}
			t.Log(secretKey, publicKey)
			publicKeys, err := age.ToPublicKeys(secretKey)
			if err != nil {
				t.Fatal(err)
			}
			if len(publicKeys) != 1 {
				t.Fatal("public keys length is not equal to 1")
			}
			if publicKeys[0] != publicKey {
				t.Fatal("public key is not equal")
			}
			rawData := []byte("hello world")
			encryptData, err := age.EncryptBytes(rawData, publicKey)
			if err != nil {
				t.Fatal(err)
			}
			t.Log(string(encryptData))
			decryptData, err := age.DecryptBytes(encryptData, secretKey)
			if err != nil {
				t.Fatal(err)
			}
			if string(decryptData) != string(rawData) {
				t.Fatal("decrypt data is not equal to raw data")
			}
		})
	}
}

func TestGlobalSecretKeysConcurrent(t *testing.T) {
	t.Cleanup(func() {
		age.SetGlobalSecretKeys()
	})

	sec1, pub1, err := age.GenX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sec2, pub2, err := age.GenX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("concurrent age payload")
	enc1, err := age.EncryptBytes(plain, pub1)
	if err != nil {
		t.Fatal(err)
	}
	enc2, err := age.EncryptBytes(plain, pub2)
	if err != nil {
		t.Fatal(err)
	}

	age.SetGlobalSecretKeys(sec1, sec2)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if (id+j)%2 == 0 {
					age.SetGlobalSecretKeys(sec1, sec2)
				} else {
					age.SetGlobalSecretKeys(sec2, sec1)
				}
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				target := enc1
				if (id+j)%2 == 1 {
					target = enc2
				}
				got, err := age.DecryptBytes(target)
				if err != nil {
					t.Errorf("DecryptBytes failed: %v", err)
					return
				}
				if !bytes.Equal(got, plain) {
					t.Errorf("DecryptBytes mismatch: got %q", got)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}
