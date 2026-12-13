package ctap2

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

// COSEKey is an EC2 P-256 public key as used for CTAP2 key agreement.
type COSEKey struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

// PinProtocol is a CTAP2 PIN/UV auth protocol (1 or 2).
type PinProtocol struct {
	Version int
}

// Shared derives the shared secret from our private key and the authenticator's key.
func (p PinProtocol) Shared(priv *ecdh.PrivateKey, peer *COSEKey) ([]byte, error) {
	if peer == nil || len(peer.X) != 32 || len(peer.Y) != 32 {
		return nil, errors.New("invalid key agreement key from authenticator")
	}
	pub, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, peer.X...), peer.Y...))
	if err != nil {
		return nil, fmt.Errorf("authenticator key agreement: %w", err)
	}
	z, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	return p.kdf(z)
}

func (p PinProtocol) kdf(z []byte) ([]byte, error) {
	if p.Version == 1 {
		h := sha256.Sum256(z)
		return h[:], nil
	}
	salt := make([]byte, 32)
	hk, err := hkdf.Key(sha256.New, z, salt, "CTAP2 HMAC key", 32)
	if err != nil {
		return nil, err
	}
	ak, err := hkdf.Key(sha256.New, z, salt, "CTAP2 AES key", 32)
	if err != nil {
		return nil, err
	}
	return append(hk, ak...), nil
}

func (p PinProtocol) aesKey(shared []byte) []byte {
	if p.Version == 1 {
		return shared
	}
	return shared[32:]
}

func (p PinProtocol) hmacKey(shared []byte) []byte {
	if p.Version == 1 {
		return shared
	}
	return shared[:32]
}

// Encrypt encrypts a multiple-of-16 plaintext.
func (p PinProtocol) Encrypt(shared, pt []byte) ([]byte, error) {
	if len(pt)%aes.BlockSize != 0 {
		return nil, errors.New("plaintext not block aligned")
	}
	block, err := aes.NewCipher(p.aesKey(shared))
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	if p.Version == 2 {
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
	}
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, pt)
	if p.Version == 2 {
		return append(iv, ct...), nil
	}
	return ct, nil
}

// Decrypt reverses Encrypt (used in tests).
func (p PinProtocol) Decrypt(shared, ct []byte) ([]byte, error) {
	iv := make([]byte, aes.BlockSize)
	if p.Version == 2 {
		if len(ct) < aes.BlockSize {
			return nil, errors.New("ciphertext too short")
		}
		iv, ct = ct[:aes.BlockSize], ct[aes.BlockSize:]
	}
	if len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("ciphertext not block aligned")
	}
	block, err := aes.NewCipher(p.aesKey(shared))
	if err != nil {
		return nil, err
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)
	return pt, nil
}

// Authenticate computes pinUvAuthParam over msg.
func (p PinProtocol) Authenticate(shared, msg []byte) []byte {
	m := hmac.New(sha256.New, p.hmacKey(shared))
	m.Write(msg)
	sum := m.Sum(nil)
	if p.Version == 1 {
		return sum[:16]
	}
	return sum
}

// PlatformKey generates an ephemeral key pair and its COSE encoding.
func PlatformKey() (*ecdh.PrivateKey, *COSEKey, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	b := priv.PublicKey().Bytes() // 0x04 || X || Y
	return priv, &COSEKey{Kty: 2, Alg: -25, Crv: 1, X: b[1:33], Y: b[33:65]}, nil
}
