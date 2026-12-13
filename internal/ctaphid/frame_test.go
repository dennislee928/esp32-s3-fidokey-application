package ctaphid

import (
	"bytes"
	"testing"
)

func TestFragmentRoundTrip(t *testing.T) {
	for _, size := range []int{0, 1, 57, 58, 59 + 57, 500, 1024} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i * 7)
		}
		pkts, err := Fragment(0x01020304, CmdCBOR, data)
		if err != nil {
			t.Fatal(err)
		}
		a := &Assembler{CID: 0x01020304}
		var done bool
		for i, p := range pkts {
			if len(p) != ReportSize {
				t.Fatalf("packet %d size %d", i, len(p))
			}
			done, err = a.Add(p)
			if err != nil {
				t.Fatal(err)
			}
			if done != (i == len(pkts)-1) {
				t.Fatalf("size %d: done=%v at packet %d/%d", size, done, i, len(pkts))
			}
		}
		if a.Cmd != CmdCBOR || !bytes.Equal(a.Data(), data) {
			t.Fatalf("size %d: mismatch", size)
		}
	}
}

func TestAssemblerOtherChannel(t *testing.T) {
	pkts, _ := Fragment(5, CmdPing, []byte{1})
	a := &Assembler{CID: 6}
	if _, err := a.Add(pkts[0]); err != ErrOtherChannel {
		t.Fatalf("got %v", err)
	}
}
