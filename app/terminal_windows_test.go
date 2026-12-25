package app

import (
	"client/opcode"
	"client/terminal"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cotunnel/packet"
	cmap "github.com/orcaman/concurrent-map"
)

func TestHasIncompleteTrailingUTF8(t *testing.T) {
	cases := []struct {
		in   []byte
		want bool
	}{
		{nil, false},
		{[]byte("hello"), false},
		{[]byte{0xC0}, false},
		{[]byte{0xC1}, false},
		{[]byte{0xF5}, false},
		{[]byte{0xFF}, false},
		{[]byte{0x80}, false},
		{[]byte{0xC4}, true},                     // split 2-byte 'ğ'
		{[]byte{0xC4, 0x9F}, false},              // complete 'ğ'
		{[]byte{0xEE, 0x82}, true},               // split 3-byte '\uE0B0'
		{[]byte{0xEE, 0x82, 0xB0}, false},        // complete '\uE0B0'
		{[]byte{0xF0, 0x9F, 0x9A}, true},         // split 4-byte '🚀'
		{[]byte{0xF0, 0x9F, 0x9A, 0x80}, false},  // complete '🚀'
		{[]byte{0xF0, 0x9F, 0x9A, 0x80, 0x80}, false},
	}
	for _, tc := range cases {
		if got := hasIncompleteTrailingUTF8(tc.in); got != tc.want {
			t.Errorf("hasIncompleteTrailingUTF8(%x) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

type packetQueue struct {
	mu     sync.Mutex
	items  []packet.Packet
	closed bool
	notify chan struct{}
}

func newPacketQueue(conn net.Conn) *packetQueue {
	q := &packetQueue{notify: make(chan struct{}, 1)}
	go func() {
		defer func() {
			q.mu.Lock()
			q.closed = true
			q.mu.Unlock()
			select {
			case q.notify <- struct{}{}:
			default:
			}
		}()
		hdr := make([]byte, 4)
		for {
			if _, err := io.ReadFull(conn, hdr); err != nil {
				return
			}
			size := int(binary.BigEndian.Uint16(hdr[0:2]))
			full := make([]byte, 4+size)
			copy(full[:4], hdr)
			if size > 0 {
				if _, err := io.ReadFull(conn, full[4:]); err != nil {
					return
				}
			}
			var p packet.Packet
			p.Fill(full)
			q.mu.Lock()
			q.items = append(q.items, p)
			q.mu.Unlock()
			select {
			case q.notify <- struct{}{}:
			default:
			}
		}
	}()
	return q
}

func (q *packetQueue) pop(t *testing.T, deadline time.Time) packet.Packet {
	t.Helper()
	for {
		q.mu.Lock()
		if len(q.items) > 0 {
			p := q.items[0]
			q.items = q.items[1:]
			q.mu.Unlock()
			return p
		}
		closed := q.closed
		q.mu.Unlock()
		if closed {
			t.Fatal("connection closed while waiting for packet")
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			t.Fatal("timed out waiting for packet")
		}
		timer := time.NewTimer(rem)
		select {
		case <-q.notify:
		case <-timer.C:
		}
		timer.Stop()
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

	// Unbounded packet queue prevents net.Pipe deadlocks under chatty shell output.
	q := newPacketQueue(serverConn)
	nextOp := func(want int16) packet.Packet {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			p := q.pop(t, deadline)
			if p.OpCode == want {
				return p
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

	// 2. Attach + Resize + Verify actual resized dimensions via computed output
	p = packet.Packet{}
	p.New(opcode.S2CDeviceAttachTerminal)
	p.WriteString(termID)
	p.WriteString("L1")
	a.S2CDeviceAttachTerminalHandler(p)
	att := nextOp(opcode.C2SDeviceAttachTerminal)
	if gotT, _ := att.ReadString(); gotT != termID {
		t.Fatalf("attach reply term=%q, want %q", gotT, termID)
	}
	if gotL, _ := att.ReadString(); gotL != "L1" {
		t.Fatalf("attach reply listener=%q, want L1", gotL)
	}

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
	p.WriteBytes([]byte("Write-Output ('E2E_' + (20+22) + '_' + $Host.UI.RawUI.WindowSize.Width + 'x' + $Host.UI.RawUI.WindowSize.Height)\r"))
	a.S2CDeviceWriteTerminalHandler(p)

	var out strings.Builder
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(out.String(), "E2E_42_110x32") {
		rp := q.pop(t, deadline)
		if rp.OpCode == opcode.C2SDeviceReadTerminal {
			tid, _ := rp.ReadString()
			lid, _ := rp.ReadString()
			data, _ := rp.ReadBytes()
			if tid == termID && lid == "L1" {
				out.Write(data)
			}
		}
	}

	// 3. Reconnect login preserves live terminal, detaches stale listener, and prunes dead entries.
	deadID := "0000"
	if deadID == termID {
		deadID = "9999"
	}
	a.Terminals.Set(deadID, &terminal.Terminal{TagName: TerminalTagName, Id: deadID, Listeners: cmap.New()})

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
	if a.GetTerminal(deadID) != nil {
		t.Fatalf("expected dead terminal %q to be pruned on login", deadID)
	}
	if a.GetTerminal(termID).Listeners.Count() != 0 {
		t.Fatalf("expected stale listeners detached on login, got %d", a.GetTerminal(termID).Listeners.Count())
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
	det := nextOp(opcode.C2SDeviceDetachTerminal)
	if gotT, _ := det.ReadString(); gotT != termID {
		t.Fatalf("detach reply term=%q, want %q", gotT, termID)
	}
	if gotL, _ := det.ReadString(); gotL != "L1" {
		t.Fatalf("detach reply listener=%q, want L1", gotL)
	}
	if a.GetTerminal(termID).Listeners.Count() != 0 {
		t.Fatalf("expected 0 listeners after detach, got %d", a.GetTerminal(termID).Listeners.Count())
	}

	p = packet.Packet{}
	p.New(opcode.S2CDeviceDeleteTerminal)
	p.WriteString(termID)
	a.S2CDeviceDeleteTerminalHandler(p)
	del := nextOp(opcode.C2SDeviceDeleteTerminal)
	if delID, _ := del.ReadString(); delID != termID || a.GetTerminal(termID) != nil {
		t.Fatalf("delete failed: delID=%q remaining=%v", delID, a.GetTerminal(termID))
	}
}
