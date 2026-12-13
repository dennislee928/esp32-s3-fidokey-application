// Package keyservice provides the high-level operations used by the app and CLI.
package keyservice

import (
	"errors"
	"fmt"

	"github.com/dennislee928/esp32-s3-fidokey/internal/ctap2"
	"github.com/dennislee928/esp32-s3-fidokey/internal/ctaphid"
)

// Status summarises a key's PIN state.
type Status struct {
	Key          ctaphid.KeyInfo `json:"key"`
	Versions     []string        `json:"versions"`
	PINSupported bool            `json:"pinSupported"`
	PINSet       bool            `json:"pinSet"`
	Retries      int             `json:"retries"` // -1 if unknown
	MinPINLength int             `json:"minPinLength"`
	PinProtocol  int             `json:"pinProtocol"`
}

var ErrNoKey = errors.New("no FIDO2 security key found; plug in your ESP32-S3 key")

// FindKey returns the key at path, or the first key (ESP32-S3 preferred) if path is empty.
func FindKey(path string) (ctaphid.KeyInfo, error) {
	keys, err := ctaphid.Enumerate()
	if err != nil {
		return ctaphid.KeyInfo{}, err
	}
	for _, k := range keys {
		if path == "" || k.Path == path {
			return k, nil
		}
	}
	if path != "" {
		return ctaphid.KeyInfo{}, errors.New("the selected key is no longer connected")
	}
	return ctaphid.KeyInfo{}, ErrNoKey
}

func withKey(path string, fn func(k ctaphid.KeyInfo, d *ctaphid.Device, info *ctap2.Info) error) error {
	k, err := FindKey(path)
	if err != nil {
		return err
	}
	d, err := ctaphid.Open(k.Path)
	if err != nil {
		return err
	}
	defer d.Close()
	info, err := ctap2.GetInfo(d)
	if err != nil {
		return err
	}
	return fn(k, d, info)
}

// GetStatus reads the key's PIN state without changing anything.
func GetStatus(path string) (*Status, error) {
	var st *Status
	err := withKey(path, func(k ctaphid.KeyInfo, d *ctaphid.Device, info *ctap2.Info) error {
		p := info.Protocol()
		st = &Status{
			Key: k, Versions: info.Versions, PINSupported: info.ClientPINSupported(),
			PINSet: info.PINSet(), Retries: -1, MinPINLength: info.MinPIN(), PinProtocol: p.Version,
		}
		if st.PINSet {
			if r, err := ctap2.Retries(d, p); err == nil {
				st.Retries = r
			}
		}
		return nil
	})
	return st, err
}

// ChangePIN verifies current and sets newPIN. On a wrong PIN the error says how many tries are left.
func ChangePIN(path, current, newPIN string) error {
	return withKey(path, func(_ ctaphid.KeyInfo, d *ctaphid.Device, info *ctap2.Info) error {
		if !info.ClientPINSupported() {
			return errors.New("this key does not support a PIN")
		}
		if !info.PINSet() {
			return errors.New("this key has no PIN set yet, so there is no current PIN to change")
		}
		if current == newPIN {
			return errors.New("the new PIN is the same as the current PIN")
		}
		if err := ctap2.ValidatePIN(newPIN, info.MinPIN()); err != nil {
			return err
		}
		p := info.Protocol()
		err := ctap2.ChangePIN(d, p, current, newPIN)
		if ctap2.IsStatus(err, ctap2.ErrPinInvalid) {
			if r, rerr := ctap2.Retries(d, p); rerr == nil {
				return fmt.Errorf("the current PIN is wrong (%d attempts left before the key locks)", r)
			}
		}
		return err
	})
}

// SetPIN sets a PIN on a key that has none (for example after a reset).
func SetPIN(path, newPIN string) error {
	return withKey(path, func(_ ctaphid.KeyInfo, d *ctaphid.Device, info *ctap2.Info) error {
		if !info.ClientPINSupported() {
			return errors.New("this key does not support a PIN")
		}
		if info.PINSet() {
			return errors.New("this key already has a PIN; use change instead")
		}
		if err := ctap2.ValidatePIN(newPIN, info.MinPIN()); err != nil {
			return err
		}
		return ctap2.SetPIN(d, info.Protocol(), newPIN)
	})
}

// Reset erases all credentials and the PIN (authenticatorReset).
func Reset(path string, onTouch func()) error {
	k, err := FindKey(path)
	if err != nil {
		return err
	}
	d, err := ctaphid.Open(k.Path)
	if err != nil {
		return err
	}
	defer d.Close()
	notified := false
	d.OnKeepalive = func(status byte) {
		if status == 2 && !notified && onTouch != nil {
			notified = true
			onTouch()
		}
	}
	return ctap2.Reset(d)
}
