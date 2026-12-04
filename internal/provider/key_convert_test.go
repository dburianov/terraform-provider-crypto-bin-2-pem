package provider

import (
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"testing"
)

func TestIsSymmetricType(t *testing.T) {
	tests := []struct {
		name     string
		keyType  string
		expected bool
	}{
		{"AES-128-GCM96", "aes128-gcm96", true},
		{"AES-256-GCM96", "aes256-gcm96", true},
		{"RSA-2048", "rsa-2048", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isSymmetricType(tt.keyType)
			if result != tt.expected {
				t.Errorf("isSymmetricType(%q) = %v, want %v", tt.keyType, result, tt.expected)
			}
		})
	}
}

func TestValidateSymmetricLength(t *testing.T) {
	tests := []struct {
		name    string
		keyType string
		key     []byte
		wantErr bool
	}{
		{"AES-128 correct", "aes128-gcm96", make([]byte, 16), false},
		{"AES-256 correct", "aes256-gcm96", make([]byte, 32), false},
		{"AES-128 wrong", "aes128-gcm96", make([]byte, 15), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateSymmetricLength(tt.keyType, tt.key)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateSymmetricLength error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestEncode(t *testing.T) {
	tests := []struct {
		name     string
		raw      []byte
		format   string
		expected string
		wantErr  bool
	}{
		{"base64", []byte("hello"), "base64", "aGVsbG8=", false},
		{"hex", []byte{0x48, 0x65, 0x6c, 0x6c, 0x6f}, "hex", "48656c6c6f", false},
		{"pem", []byte("hello"), "pem", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := encode(tt.raw, tt.format, "")
			if (err != nil) != tt.wantErr {
				t.Errorf("encode error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if result != tt.expected {
				t.Errorf("encode = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestEncodePair(t *testing.T) {
	priv, err := rsa.GenerateKey(nil, 2048)
	if err != nil {
		t.Fatal(err)
	}
	privEnc, pubEnc, err := encodePair(priv, &priv.PublicKey, "base64")
	if err != nil {
		t.Errorf("encodePair error = %v", err)
	}
	if privEnc == "" || pubEnc == "" {
		t.Error("Expected non-empty encodings")
	}
}

func TestParseAndValidateAsymmetric(t *testing.T) {
	tests := []struct {
		name      string
		keyType   string
		generate  func() ([]byte, []byte, error)
		wantErr   bool
	}{
		{"RSA-2048", "rsa-2048", func() ([]byte, []byte, error) {
			priv, err := rsa.GenerateKey(nil, 2048)
			if err != nil {
				return nil, nil, err
			}
			return marshalRSAKeys(priv)
		}, false},
		{"Ed25519", "ed25519", func() ([]byte, []byte, error) {
			seed := make([]byte, ed25519.SeedSize)
			seed[0] = 1
			priv := ed25519.NewKeyFromSeed(seed)
			return marshalEd25519Keys(priv)
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			privDER, pubDER, err := tt.generate()
			if err != nil {
				t.Fatalf("Failed to generate keys: %v", err)
			}
			priv, pub, err := parseAndValidateAsymmetric(tt.keyType, privDER, pubDER)
			if (err != nil) != tt.wantErr {
				t.Errorf("parseAndValidateAsymmetric error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr {
				return
			}
			if priv == nil || pub == nil {
				t.Error("Expected non-nil keys")
			}
		})
	}
}

func marshalRSAKeys(priv *rsa.PrivateKey) ([]byte, []byte, error) {
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	return privDER, pubDER, nil
}

func marshalEd25519Keys(priv ed25519.PrivateKey) ([]byte, []byte, error) {
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		return nil, nil, err
	}
	return privDER, pubDER, nil
}

func TestSamePublic(t *testing.T) {
	priv, err := rsa.GenerateKey(nil, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// Use the public key directly from the private key
	pub := priv.Public()
	// samePublic expects both arguments to be public keys
	if !samePublic(pub, pub) {
		t.Error("Expected samePublic to return true for same public key")
	}
}
