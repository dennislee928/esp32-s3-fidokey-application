package ctap2

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// fakeKey is a minimal in-memory authenticator implementing clientPIN.
type fakeKey struct {
	t       *testing.T
	priv    *ecdh.PrivateKey
	pinHash []byte // first 16 bytes of SHA-256(PIN)
	retries uint
	protos  []uint
}

func newFake(t *testing.T, pin string, protos ...uint) *fakeKey {
	priv, _, err := PlatformKey()
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte(pin))
	return &fakeKey{t: t, priv: priv, pinHash: h[:16], retries: 8, protos: protos}
}

func (f *fakeKey) CBOR(cmd byte, params []byte) (byte, []byte, error) {
	switch cmd {
	case cmdGetInfo:
		b, _ := enc.Marshal(Info{Versions: []string{"FIDO_2_0"}, Options: map[string]bool{"clientPin": true}, PinProtocols: f.protos})
		return 0, b, nil
	case cmdClientPIN:
	default:
		return 0x01, nil, nil
	}
	var req clientPINReq
	if err := cbor.Unmarshal(params, &req); err != nil {
		f.t.Fatal(err)
	}
	p := PinProtocol{Version: int(req.Proto)}
	switch req.Sub {
	case subGetRetries:
		r := f.retries
		b, _ := enc.Marshal(clientPINResp{Retries: &r})
		return 0, b, nil
	case subGetKeyAgreement:
		pub := f.priv.PublicKey().Bytes()
		b, _ := enc.Marshal(clientPINResp{KeyAgreement: &COSEKey{Kty: 2, Alg: -25, Crv: 1, X: pub[1:33], Y: pub[33:]}})
		return 0, b, nil
	case subSetPIN:
		shared, err := p.Shared(f.priv, req.KeyAgreement)
		if err != nil {
			f.t.Fatal(err)
		}
		if f.pinHash != nil {
			return 0x30, nil, nil // CTAP2_ERR_NOT_ALLOWED: PIN already set
		}
		if !hmac.Equal(p.Authenticate(shared, req.NewPinEnc), req.Auth) {
			return ErrPinAuthInvalid, nil, nil
		}
		np, _ := p.Decrypt(shared, req.NewPinEnc)
		h := sha256.Sum256(bytes.TrimRight(np, "\x00"))
		f.pinHash = h[:16]
		return 0, nil, nil
	case subChangePIN:
		shared, err := p.Shared(f.priv, req.KeyAgreement)
		if err != nil {
			f.t.Fatal(err)
		}
		want := p.Authenticate(shared, append(append([]byte{}, req.NewPinEnc...), req.PinHashEnc...))
		if !hmac.Equal(want, req.Auth) {
			return ErrPinAuthInvalid, nil, nil
		}
		f.retries--
		ph, _ := p.Decrypt(shared, req.PinHashEnc)
		if !bytes.Equal(ph, f.pinHash) {
			return ErrPinInvalid, nil, nil
		}
		f.retries = 8
		np, _ := p.Decrypt(shared, req.NewPinEnc)
		if len(np) != 64 {
			f.t.Fatalf("padded PIN length %d", len(np))
		}
		np = bytes.TrimRight(np, "\x00")
		if len(np) < 4 {
			return ErrPinPolicyViolation, nil, nil
		}
		h := sha256.Sum256(np)
		f.pinHash = h[:16]
		return 0, nil, nil
	}
	return 0x01, nil, nil
}

func TestChangePIN(t *testing.T) {
	for _, protos := range [][]uint{{1}, {2, 1}} {
		f := newFake(t, "1234", protos...)
		info, err := GetInfo(f)
		if err != nil {
			t.Fatal(err)
		}
		p := info.Protocol()
		if p.Version != int(protos[0]) {
			t.Fatalf("picked v%d", p.Version)
		}
		if err := ChangePIN(f, p, "0000", "5678"); !IsStatus(err, ErrPinInvalid) {
			t.Fatalf("v%d wrong PIN: got %v", p.Version, err)
		}
		if r, _ := Retries(f, p); r != 7 {
			t.Fatalf("retries %d", r)
		}
		if err := ChangePIN(f, p, "1234", "5678"); err != nil {
			t.Fatalf("v%d change: %v", p.Version, err)
		}
		if err := ChangePIN(f, p, "5678", "ünï🔑"); err != nil {
			t.Fatalf("v%d change unicode: %v", p.Version, err)
		}
		if err := ChangePIN(f, p, "ünï🔑", "1234"); err != nil {
			t.Fatalf("v%d change back: %v", p.Version, err)
		}
	}
}

func TestSetPIN(t *testing.T) {
	for _, v := range []uint{1, 2} {
		f := newFake(t, "x", v)
		f.pinHash = nil
		p := PinProtocol{Version: int(v)}
		if err := SetPIN(f, p, "110462"); err != nil {
			t.Fatalf("v%d set: %v", v, err)
		}
		if err := ChangePIN(f, p, "110462", "2468"); err != nil {
			t.Fatalf("v%d change after set: %v", v, err)
		}
	}
}

func TestEncryptRoundTrip(t *testing.T) {
	for _, v := range []int{1, 2} {
		shared := bytes.Repeat([]byte{7}, 32*v)
		p := PinProtocol{Version: v}
		pt := bytes.Repeat([]byte("abcdefghijklmnop"), 4)
		ct, err := p.Encrypt(shared, pt)
		if err != nil {
			t.Fatal(err)
		}
		got, err := p.Decrypt(shared, ct)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("v%d round trip failed", v)
		}
		if n := len(p.Authenticate(shared, pt)); n != map[int]int{1: 16, 2: 32}[v] {
			t.Fatalf("v%d auth len %d", v, n)
		}
	}
}

func TestValidatePIN(t *testing.T) {
	cases := map[string]bool{"123": false, "1234": true, "🔑🔑🔑🔑": true, string(bytes.Repeat([]byte("a"), 64)): false}
	for pin, ok := range cases {
		if (ValidatePIN(pin, 4) == nil) != ok {
			t.Errorf("ValidatePIN(%q) ok=%v", pin, !ok)
		}
	}
}
