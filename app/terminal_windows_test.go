package app

import (
	"client/opcode"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/cotunnel/packet"
)

func TestHasIncompleteTrailingUTF8(t *testing.T) {
	cases := []struct {
		in   []byte
		want bool
	}{
		{[]byte("hello"), false},
		{[]byte{0xFF}, false},
		{[]byte{0x80}, false},
		{[]byte{0xC4}, true},                 // split Turkish 'ğ'
		{[]byte{0xC4, 0x9F}, false},          // complete 'ğ'
		{[]byte{0xF0, 0x9F, 0x9A}, true},     // split '🚀'
		{[]byte{0xF0, 0x9F, 0x9A, 0x80}, false},
		{[]byte{0xF0, 0x9F, 0x9A, 0x80, 0x80}, false},
	}
	for _, tc := range cases {
		if got := hasIncompleteTrailingUTF8(tc.in); got != tc.want {
			t.Errorf("hasIncompleteTrailingUTF8(%x) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestWindowsTerminalPacketLifecycle(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	a, err := New(&Options{Token: "test-token"})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	a.Conn = clientConn

	pktCh := make(chan packet.Packet, 128)
	go func() {
		defer close(pktCh)
		hdr := make([]byte, 4)
		for {
			if _, err := io.ReadFull(serverConn, hdr); err != nil {
				return
			}
			size := int(binary.BigEndian.Uint16(hdr[0:2]))
			full := make([]byte, 4+size)
			copy(full[:4], hdr)
			if size > 0 {
				if _, err := io.ReadFull(serverConn, full[4:]); err != nil {
					return
				}
			}
			var p packet.Packet
			p.Fill(full)
			pktCh <- p
		}
	}()

	nextOp := func(want int16) packet.Packet {
		t.Helper()
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		for {
			select {
			case p, ok := <-pktCh:
				if !ok {
					t.Fatalf("closed before opcode %d", want)
				}
				if p.OpCode == want {
					return p
				}
			case <-timer.C:
				t.Fatalf("timed out waiting for opcode %d", want)
			}
		}
	}

	// 1. Create
	var p packet.Packet
	p.New(opcode.S2CDeviceCreateTerminal)
	p.WriteString("user-42")
	a.S2CDeviceCreateTerminalHandler(p)

	created := nextOp(opcode.C2SDeviceCreateTerminal)
	termID, _ := created.ReadString()
	createdBy, _ := created.ReadString()
	if len(termID) != TerminalUIdSize || createdBy != "user-42" {
		t.Fatalf("unexpected create reply: id=%q by=%q", termID, createdBy)
	}
	defer a.DeleteTerminal(termID)

	// 2. Attach + Resize + Write computed output -> Read
	p = packet.Packet{}
	p.New(opcode.S2CDeviceAttachTerminal)
	p.WriteString(termID)
	p.WriteString("L1")
	a.S2CDeviceAttachTerminalHandler(p)
	nextOp(opcode.C2SDeviceAttachTerminal)

	p = packet.Packet{}
	p.New(opcode.S2CDeviceResizeTerminal)
	p.WriteString(termID)
	p.WriteString("L1")
	p.WriteInteger(32)
	p.WriteInteger(110)
	a.S2CDeviceResizeTerminalHandler(p)

	p = packet.Packet{}
	p.New(opcode.S2CDeviceWriteTerminal)
	p.WriteString(termID)
	p.WriteString("L1")
	p.WriteBytes([]byte("Write-Output ('E2E_' + (20+22))\r"))
	a.S2CDeviceWriteTerminalHandler(p)

	var out strings.Builder
	deadline := time.After(15 * time.Second)
	for !strings.Contains(out.String(), "E2E_42") {
		select {
		case rp, ok := <-pktCh:
			if !ok {
				t.Fatalf("closed before output; got:\n%s", out.String())
			}
			if rp.OpCode == opcode.C2SDeviceReadTerminal {
				tid, _ := rp.ReadString()
				lid, _ := rp.ReadString()
				data, _ := rp.ReadBytes()
				if tid == termID && lid == "L1" {
					out.Write(data)
				}
			}
		case <-deadline:
			t.Fatalf("timed out waiting for E2E output; got:\n%s", out.String())
		}
	}

	// 3. Reconnect login preserves live terminal + detaches stale listener
	p = packet.Packet{}
	p.New(opcode.S2CDeviceLogin)
	p.WriteByte(0)
	a.S2CDeviceLoginHandler(p)

	list := nextOp(opcode.C2SDeviceTerminals)
	count, _ := list.ReadInteger()
	listedID, _ := list.ReadString()
	if count != 1 || listedID != termID {
		t.Fatalf("expected [%q] on reconnect, got count=%d id=%q", termID, count, listedID)
	}

	// 4. Re-attach, Detach, Delete
	p = packet.Packet{}
	p.New(opcode.S2CDeviceAttachTerminal)
	p.WriteString(termID)
	p.WriteString("L1")
	a.S2CDeviceAttachTerminalHandler(p)
	nextOp(opcode.C2SDeviceAttachTerminal)

	p = packet.Packet{}
	p.New(opcode.S2CDeviceDetachTerminal)
	p.WriteString(termID)
	p.WriteString("L1")
	a.S2CDeviceDetachTerminalHandler(p)
	nextOp(opcode.C2SDeviceDetachTerminal)

	p = packet.Packet{}
	p.New(opcode.S2CDeviceDeleteTerminal)
	p.WriteString(termID)
	a.S2CDeviceDeleteTerminalHandler(p)
	del := nextOp(opcode.C2SDeviceDeleteTerminal)
	if delID, _ := del.ReadString(); delID != termID || a.GetTerminal(termID) != nil {
		t.Fatalf("delete failed: delID=%q remaining=%v", delID, a.GetTerminal(termID))
	}
}
