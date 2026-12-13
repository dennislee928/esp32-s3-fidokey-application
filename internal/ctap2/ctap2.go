// Package ctap2 implements the subset of CTAP 2.x needed to change a PIN.
package ctap2

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
)

const (
	cmdGetInfo   = 0x04
	cmdClientPIN = 0x06

	subGetRetries      = 0x01
	subGetKeyAgreement = 0x02
	subSetPIN          = 0x03
	subChangePIN       = 0x04
)

// Transport sends one CTAP2 command and returns the status byte and CBOR body.
type Transport interface {
	CBOR(cmd byte, params []byte) (byte, []byte, error)
}

// StatusError is a non-zero CTAP2 status code.
type StatusError struct {
	Code byte
}

const (
	ErrPinInvalid         = 0x31
	ErrPinBlocked         = 0x32
	ErrPinAuthInvalid     = 0x33
	ErrPinAuthBlocked     = 0x34
	ErrPinNotSet          = 0x35
	ErrPinPolicyViolation = 0x37
)

func (e *StatusError) Error() string {
	switch e.Code {
	case ErrPinInvalid:
		return "the current PIN is wrong"
	case ErrPinBlocked:
		return "the PIN is blocked after too many wrong attempts; the key must be reset"
	case ErrPinAuthInvalid:
		return "PIN authentication failed"
	case ErrPinAuthBlocked:
		return "too many wrong PINs in a row; unplug the key, plug it back in and try again"
	case ErrPinNotSet:
		return "this key has no PIN set yet"
	case ErrPinPolicyViolation:
		return "the new PIN does not meet the key's PIN policy"
	case 0x01:
		return "the key does not support this command"
	}
	return fmt.Sprintf("security key returned error 0x%02x", e.Code)
}

// IsStatus reports whether err is a StatusError with the given code.
func IsStatus(err error, code byte) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Code == code
}

var enc cbor.EncMode

func init() {
	var err error
	enc, err = cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(err)
	}
}

func call(t Transport, cmd byte, req any, resp any) error {
	var params []byte
	if req != nil {
		var err error
		if params, err = enc.Marshal(req); err != nil {
			return err
		}
	}
	status, body, err := t.CBOR(cmd, params)
	if err != nil {
		return err
	}
	if status != 0 {
		return &StatusError{Code: status}
	}
	if resp != nil && len(body) > 0 {
		if err := cbor.Unmarshal(body, resp); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

// Info is the parsed authenticatorGetInfo response.
type Info struct {
	Versions     []string        `cbor:"1,keyasint" json:"versions"`
	Extensions   []string        `cbor:"2,keyasint" json:"extensions"`
	AAGUID       []byte          `cbor:"3,keyasint" json:"aaguid"`
	Options      map[string]bool `cbor:"4,keyasint" json:"options"`
	MaxMsgSize   uint            `cbor:"5,keyasint" json:"maxMsgSize"`
	PinProtocols []uint          `cbor:"6,keyasint" json:"pinProtocols"`
	MinPINLength uint            `cbor:"13,keyasint" json:"minPinLength"`
}

// ClientPINSupported reports whether the key supports a PIN at all.
func (i *Info) ClientPINSupported() bool {
	_, ok := i.Options["clientPin"]
	return ok
}

// PINSet reports whether a PIN is currently set.
func (i *Info) PINSet() bool { return i.Options["clientPin"] }

// Protocol picks the best PIN protocol supported by the key.
func (i *Info) Protocol() PinProtocol {
	if slices.Contains(i.PinProtocols, 2) {
		return PinProtocol{Version: 2}
	}
	return PinProtocol{Version: 1}
}

// MinPIN returns the minimum PIN length in code points (default 4).
func (i *Info) MinPIN() int {
	if i.MinPINLength > 4 {
		return int(i.MinPINLength)
	}
	return 4
}

func GetInfo(t Transport) (*Info, error) {
	var info Info
	if err := call(t, cmdGetInfo, nil, &info); err != nil {
		return nil, fmt.Errorf("getInfo: %w", err)
	}
	return &info, nil
}

type clientPINReq struct {
	Proto        uint     `cbor:"1,keyasint,omitempty"`
	Sub          uint     `cbor:"2,keyasint"`
	KeyAgreement *COSEKey `cbor:"3,keyasint,omitempty"`
	Auth         []byte   `cbor:"4,keyasint,omitempty"`
	NewPinEnc    []byte   `cbor:"5,keyasint,omitempty"`
	PinHashEnc   []byte   `cbor:"6,keyasint,omitempty"`
}

type clientPINResp struct {
	KeyAgreement *COSEKey `cbor:"1,keyasint"`
	Token        []byte   `cbor:"2,keyasint"`
	Retries      *uint    `cbor:"3,keyasint"`
	PowerCycle   bool     `cbor:"4,keyasint"`
}

// Retries returns the number of PIN attempts left.
func Retries(t Transport, p PinProtocol) (int, error) {
	var r clientPINResp
	if err := call(t, cmdClientPIN, clientPINReq{Proto: uint(p.Version), Sub: subGetRetries}, &r); err != nil {
		return 0, err
	}
	if r.Retries == nil {
		return 0, errors.New("key did not report PIN retries")
	}
	return int(*r.Retries), nil
}

func keyAgreement(t Transport, p PinProtocol) (*COSEKey, error) {
	var r clientPINResp
	if err := call(t, cmdClientPIN, clientPINReq{Proto: uint(p.Version), Sub: subGetKeyAgreement}, &r); err != nil {
		return nil, err
	}
	if r.KeyAgreement == nil {
		return nil, errors.New("key did not return a key agreement key")
	}
	return r.KeyAgreement, nil
}

// ValidatePIN checks the CTAP2 PIN rules: at least minLen code points, at most 63 bytes.
func ValidatePIN(pin string, minLen int) error {
	if !utf8.ValidString(pin) {
		return errors.New("PIN is not valid text")
	}
	if n := utf8.RuneCountInString(pin); n < minLen {
		return fmt.Errorf("PIN must be at least %d characters", minLen)
	}
	if len(pin) > 63 {
		return errors.New("PIN must be at most 63 bytes")
	}
	return nil
}

func padPIN(pin string) []byte {
	b := make([]byte, 64)
	copy(b, pin)
	return b
}

// ChangePIN changes the PIN from current to newPIN.
func ChangePIN(t Transport, p PinProtocol, current, newPIN string) error {
	peer, err := keyAgreement(t, p)
	if err != nil {
		return err
	}
	priv, platform, err := PlatformKey()
	if err != nil {
		return err
	}
	shared, err := p.Shared(priv, peer)
	if err != nil {
		return err
	}
	h := sha256.Sum256([]byte(current))
	pinHashEnc, err := p.Encrypt(shared, h[:16])
	if err != nil {
		return err
	}
	newPinEnc, err := p.Encrypt(shared, padPIN(newPIN))
	if err != nil {
		return err
	}
	auth := p.Authenticate(shared, append(slices.Clone(newPinEnc), pinHashEnc...))
	return call(t, cmdClientPIN, clientPINReq{
		Proto: uint(p.Version), Sub: subChangePIN, KeyAgreement: platform,
		Auth: auth, NewPinEnc: newPinEnc, PinHashEnc: pinHashEnc,
	}, nil)
}

const cmdReset = 0x07

// Reset performs authenticatorReset: it erases all credentials and the PIN.
// Most keys only accept it within ~10 s of power-up and may require a touch.
func Reset(t Transport) error {
	return call(t, cmdReset, nil, nil)
}

// SetPIN sets the first PIN on a key that has none.
func SetPIN(t Transport, p PinProtocol, newPIN string) error {
	peer, err := keyAgreement(t, p)
	if err != nil {
		return err
	}
	priv, platform, err := PlatformKey()
	if err != nil {
		return err
	}
	shared, err := p.Shared(priv, peer)
	if err != nil {
		return err
	}
	newPinEnc, err := p.Encrypt(shared, padPIN(newPIN))
	if err != nil {
		return err
	}
	return call(t, cmdClientPIN, clientPINReq{
		Proto: uint(p.Version), Sub: subSetPIN, KeyAgreement: platform,
		Auth: p.Authenticate(shared, newPinEnc), NewPinEnc: newPinEnc,
	}, nil)
}
