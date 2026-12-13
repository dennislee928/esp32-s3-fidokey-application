// Package ctaphid implements the CTAPHID transport (FIDO CTAP 2.x, section 11.2).
package ctaphid

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	ReportSize = 64

	CmdPing      = 0x81
	CmdMsg       = 0x83
	CmdInit      = 0x86
	CmdCBOR      = 0x90
	CmdCancel    = 0x91
	CmdKeepalive = 0xBB
	CmdError     = 0xBF

	BroadcastCID = 0xFFFFFFFF

	initPayload = ReportSize - 7 // 57
	contPayload = ReportSize - 5 // 59
	maxPayload  = initPayload + 128*contPayload
)

// Fragment splits a message into 64-byte CTAPHID packets.
func Fragment(cid uint32, cmd byte, data []byte) ([][]byte, error) {
	if len(data) > maxPayload {
		return nil, fmt.Errorf("ctaphid: payload too large (%d bytes)", len(data))
	}
	var pkts [][]byte
	p := make([]byte, ReportSize)
	binary.BigEndian.PutUint32(p[0:4], cid)
	p[4] = cmd
	binary.BigEndian.PutUint16(p[5:7], uint16(len(data)))
	n := copy(p[7:], data)
	pkts = append(pkts, p)
	data = data[n:]
	for seq := byte(0); len(data) > 0; seq++ {
		p := make([]byte, ReportSize)
		binary.BigEndian.PutUint32(p[0:4], cid)
		p[4] = seq
		n := copy(p[5:], data)
		data = data[n:]
		pkts = append(pkts, p)
	}
	return pkts, nil
}

// Assembler rebuilds a message from packets of a single channel.
type Assembler struct {
	CID  uint32
	Cmd  byte
	need int
	buf  []byte
	seq  byte
	init bool
}

var ErrOtherChannel = errors.New("ctaphid: packet for another channel")

// Add feeds one packet. It returns true once the message is complete.
func (a *Assembler) Add(p []byte) (bool, error) {
	if len(p) < ReportSize {
		return false, fmt.Errorf("ctaphid: short packet (%d bytes)", len(p))
	}
	if binary.BigEndian.Uint32(p[0:4]) != a.CID {
		return false, ErrOtherChannel
	}
	if !a.init {
		if p[4]&0x80 == 0 {
			return false, errors.New("ctaphid: expected init packet")
		}
		a.Cmd = p[4]
		a.need = int(binary.BigEndian.Uint16(p[5:7]))
		if a.need > maxPayload {
			return false, errors.New("ctaphid: bad length")
		}
		a.init = true
		a.buf = append(a.buf[:0], p[7:7+min(a.need, initPayload)]...)
		return len(a.buf) >= a.need, nil
	}
	if p[4]&0x80 != 0 {
		return false, errors.New("ctaphid: unexpected init packet")
	}
	if p[4] != a.seq {
		return false, fmt.Errorf("ctaphid: bad sequence %d, want %d", p[4], a.seq)
	}
	a.seq++
	a.buf = append(a.buf, p[5:5+min(a.need-len(a.buf), contPayload)]...)
	return len(a.buf) >= a.need, nil
}

// Data returns the reassembled payload.
func (a *Assembler) Data() []byte { return a.buf }
