package ctaphid

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	hid "github.com/sstallion/go-hid"
)

const (
	FIDOUsagePage = 0xF1D0
	FIDOUsage     = 0x01
	EspressifVID  = 0x303A
)

// KeyInfo describes an attached FIDO HID device.
type KeyInfo struct {
	Path         string `json:"path"`
	VendorID     uint16 `json:"vendorId"`
	ProductID    uint16 `json:"productId"`
	Serial       string `json:"serial"`
	Product      string `json:"product"`
	Manufacturer string `json:"manufacturer"`
	IsESP32      bool   `json:"isEsp32"`
}

var initOnce sync.Once
var initErr error

func ensureInit() error {
	initOnce.Do(func() { setUTF8Locale(); initErr = hid.Init() })
	return initErr
}

// Enumerate lists FIDO HID interfaces of Espressif (ESP32-S3) devices.
func Enumerate() (out []KeyInfo, err error) {
	if err := ensureInit(); err != nil {
		return nil, err
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("listing USB devices failed: %v", r)
		}
	}()
	seen := map[string]bool{}
	err = hid.Enumerate(EspressifVID, hid.ProductIDAny, func(d *hid.DeviceInfo) error {
		if d.UsagePage != FIDOUsagePage || d.Usage != FIDOUsage || seen[d.Path] {
			return nil
		}
		seen[d.Path] = true
		out = append(out, KeyInfo{
			Path: d.Path, VendorID: d.VendorID, ProductID: d.ProductID,
			Serial: d.SerialNbr, Product: d.ProductStr, Manufacturer: d.MfrStr,
			IsESP32: d.VendorID == EspressifVID,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// Device is an open CTAPHID channel to an authenticator.
type Device struct {
	dev     *hid.Device
	cid     uint32
	Timeout time.Duration
	// OnKeepalive is called when the authenticator reports UP needed (status 2).
	OnKeepalive func(status byte)
}

// Open opens the device at path and allocates a channel.
func Open(path string) (*Device, error) {
	if err := ensureInit(); err != nil {
		return nil, err
	}
	hd, err := hid.OpenPath(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open security key: %w", err)
	}
	d := &Device{dev: hd, cid: BroadcastCID, Timeout: 30 * time.Second}
	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	resp, err := d.transact(CmdInit, nonce, 3*time.Second)
	if err != nil {
		hd.Close()
		return nil, fmt.Errorf("CTAPHID_INIT failed: %w", err)
	}
	if len(resp) < 17 || !bytes.Equal(resp[:8], nonce) {
		hd.Close()
		return nil, errors.New("CTAPHID_INIT: bad response")
	}
	d.cid = binary.BigEndian.Uint32(resp[8:12])
	return d, nil
}

func (d *Device) Close() error { return d.dev.Close() }

// CBOR sends a CTAP2 command byte plus CBOR parameters and returns status + body.
func (d *Device) CBOR(cmd byte, params []byte) (byte, []byte, error) {
	resp, err := d.transact(CmdCBOR, append([]byte{cmd}, params...), d.Timeout)
	if err != nil {
		return 0, nil, err
	}
	if len(resp) < 1 {
		return 0, nil, errors.New("empty CTAP2 response")
	}
	return resp[0], resp[1:], nil
}

func (d *Device) write(p []byte) error {
	// hidapi wants a leading report ID byte (0 = none).
	buf := append([]byte{0}, p...)
	_, err := d.dev.Write(buf)
	return err
}

func (d *Device) transact(cmd byte, data []byte, timeout time.Duration) ([]byte, error) {
	pkts, err := Fragment(d.cid, cmd, data)
	if err != nil {
		return nil, err
	}
	for _, p := range pkts {
		if err := d.write(p); err != nil {
			return nil, fmt.Errorf("write to key failed: %w", err)
		}
	}
	deadline := time.Now().Add(timeout)
	for {
		a := &Assembler{CID: d.cid}
		for {
			left := time.Until(deadline)
			if left <= 0 {
				return nil, errors.New("timed out waiting for the security key")
			}
			buf := make([]byte, ReportSize)
			n, err := d.dev.ReadWithTimeout(buf, min(left, 500*time.Millisecond))
			if err != nil {
				if errors.Is(err, hid.ErrTimeout) {
					continue
				}
				return nil, fmt.Errorf("read from key failed: %w", err)
			}
			if n == 0 {
				continue
			}
			done, err := a.Add(buf)
			if errors.Is(err, ErrOtherChannel) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if done {
				break
			}
		}
		switch a.Cmd {
		case CmdKeepalive:
			if d.OnKeepalive != nil && len(a.Data()) > 0 {
				d.OnKeepalive(a.Data()[0])
			}
			continue
		case CmdError:
			code := byte(0)
			if len(a.Data()) > 0 {
				code = a.Data()[0]
			}
			return nil, fmt.Errorf("CTAPHID error 0x%02x", code)
		case cmd:
			return a.Data(), nil
		default:
			return nil, fmt.Errorf("unexpected CTAPHID response 0x%02x", a.Cmd)
		}
	}
}
