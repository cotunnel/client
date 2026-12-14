package app

import (
	"bytes"
	"client/opcode"
	"client/utils"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/cotunnel/packet"
)

type sliceConn struct {
	data []byte
	off  int
}

func (c *sliceConn) Read(p []byte) (int, error) {
	if c.off >= len(c.data) {
		return 0, io.EOF
	}
	n := copy(p, c.data[c.off:])
	c.off += n
	return n, nil
}
func (c *sliceConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c *sliceConn) Close() error                     { return nil }
func (c *sliceConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *sliceConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *sliceConn) SetDeadline(time.Time) error      { return nil }
func (c *sliceConn) SetReadDeadline(time.Time) error  { return nil }
func (c *sliceConn) SetWriteDeadline(time.Time) error { return nil }

type oneByteConn struct{ net.Conn }

func (c oneByteConn) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return c.Conn.Read(p)
}

func makeWireFrame(tb testing.TB, key []byte, p packet.Packet) []byte {
	tb.Helper()
	enc, err := utils.EncryptAES(key, p.GetBytes())
	if err != nil {
		tb.Fatalf("EncryptAES: %v", err)
	}
	frame := make([]byte, 4+len(enc))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(enc)))
	copy(frame[4:], enc)
	return frame
}

func readWireFrame(conn net.Conn, key []byte) (packet.Packet, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return packet.Packet{}, err
	}
	enc := make([]byte, int(binary.BigEndian.Uint16(hdr[0:2])))
	if _, err := io.ReadFull(conn, enc); err != nil {
		return packet.Packet{}, err
	}
	plain, err := utils.DecryptAES(key, enc)
	if err != nil {
		return packet.Packet{}, err
	}
	var out packet.Packet
	out.Fill(plain)
	return out, nil
}

func TestControlPlaneIntegrityAndNonBlockingPing(t *testing.T) {
	key := bytes.Repeat([]byte{0x2A}, 32)

	t.Run("FragmentedReadAndNonBlockingPing", func(t *testing.T) {
		clientPipe, serverPipe := net.Pipe()
		a, err := New(&Options{})
		if err != nil {
			t.Fatal(err)
		}
		a.Conn = clientPipe
		a.IsEncrypted = true
		a.EncryptionKey = key

		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			a.serveConn(oneByteConn{clientPipe})
		}()

		var pingPkt, largePkt, gwPkt packet.Packet
		pingPkt.New(opcode.S2CDevicePing)
		largePkt.New(opcode.S2CDeviceGateway)
		largePkt.WriteByte(1)
		largePkt.WriteBytes(bytes.Repeat([]byte("P"), 16384))
		gwPkt.New(opcode.S2CDeviceGateway)
		gwPkt.WriteByte(2)

		var burst []byte
		burst = append(burst, makeWireFrame(t, key, pingPkt)...)
		burst = append(burst, makeWireFrame(t, key, largePkt)...)
		burst = append(burst, makeWireFrame(t, key, gwPkt)...)

		go func() { _, _ = serverPipe.Write(burst) }()

		start := time.Now()
		_ = serverPipe.SetReadDeadline(time.Now().Add(3 * time.Second))
		resp, err := readWireFrame(serverPipe, key)
		if err != nil {
			t.Fatalf("readWireFrame gateway: %v", err)
		}
		if elapsed := time.Since(start); resp.OpCode != opcode.C2SDeviceGateway || elapsed > 750*time.Millisecond {
			t.Fatalf("unexpected gateway reply: opcode=%d elapsed=%v", resp.OpCode, elapsed)
		}
		resp2, err := readWireFrame(serverPipe, key)
		if err != nil || resp2.OpCode != opcode.C2SDevicePing {
			t.Fatalf("expected C2SDevicePing, got opcode=%d err=%v", resp2.OpCode, err)
		}
		_ = serverPipe.Close()
		_ = clientPipe.Close()
		<-serveDone
	})

	t.Run("ConcurrentWriteIntegrity", func(t *testing.T) {
		const workers, perWorker = 8, 50
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		errCh := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				errCh <- err
				return
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			seen := make(map[int]bool, workers*perWorker)
			for i := 0; i < workers*perWorker; i++ {
				p, err := readWireFrame(conn, key)
				if err != nil {
					errCh <- fmt.Errorf("frame #%d: %w", i, err)
					return
				}
				id, err := p.ReadInteger()
				if err != nil {
					errCh <- err
					return
				}
				body, err := p.ReadBytes()
				if err != nil || len(body) != 64 {
					errCh <- fmt.Errorf("body len=%d err=%v", len(body), err)
					return
				}
				seen[id] = true
			}
			if len(seen) != workers*perWorker {
				errCh <- fmt.Errorf("got %d unique msgs, want %d", len(seen), workers*perWorker)
				return
			}
			errCh <- nil
		}()

		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		a, _ := New(&Options{})
		a.Conn = conn
		a.IsEncrypted = true
		a.EncryptionKey = key
		payload := bytes.Repeat([]byte("T"), 64)

		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func(w int) {
				defer wg.Done()
				for s := 0; s < perWorker; s++ {
					var p packet.Packet
					p.New(opcode.C2SDeviceReadTerminal)
					p.WriteInteger(w*perWorker + s)
					p.WriteBytes(payload)
					a.Write(p)
				}
			}(w)
		}
		wg.Wait()
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	})
}

func benchmarkAppWriteEncrypted(b *testing.B, payloadSize int) {
	a, _ := New(&Options{})
	a.Conn = &sliceConn{}
	a.IsEncrypted = true
	a.EncryptionKey = bytes.Repeat([]byte{0x2A}, 32)

	var p packet.Packet
	p.New(opcode.C2SDeviceReadTerminal)
	p.WriteString("1234")
	p.WriteString("listener-1")
	p.WriteBytes(bytes.Repeat([]byte("Z"), payloadSize))

	b.SetBytes(int64(payloadSize))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.Write(p)
	}
}

func BenchmarkAppWriteEncrypted_64B(b *testing.B) { benchmarkAppWriteEncrypted(b, 64) }
func BenchmarkAppWriteEncrypted_4KB(b *testing.B) { benchmarkAppWriteEncrypted(b, 4096) }

func benchmarkServeConnEncrypted(b *testing.B, payloadSize int) {
	const batchFrames = 32
	key := bytes.Repeat([]byte{0x2A}, 32)
	var p packet.Packet
	p.New(opcode.S2CDeviceGateway)
	p.WriteByte(1)
	p.WriteBytes(bytes.Repeat([]byte("P"), payloadSize))

	var stream []byte
	for i := 0; i < batchFrames; i++ {
		stream = append(stream, makeWireFrame(b, key, p)...)
	}

	conn := &sliceConn{data: stream}
	a, _ := New(&Options{})
	a.Conn = conn
	a.IsEncrypted = true
	a.EncryptionKey = key

	b.SetBytes(int64(batchFrames * payloadSize))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		conn.off = 0
		a.serveConn(conn)
	}
}

func BenchmarkServeConnEncrypted_64B(b *testing.B) { benchmarkServeConnEncrypted(b, 64) }
func BenchmarkServeConnEncrypted_4KB(b *testing.B) { benchmarkServeConnEncrypted(b, 4096) }

func BenchmarkPingHeadOfLineLatency(b *testing.B) {
	key := bytes.Repeat([]byte{0x2A}, 32)
	var pingPkt, gwPkt packet.Packet
	pingPkt.New(opcode.S2CDevicePing)
	gwPkt.New(opcode.S2CDeviceGateway)
	gwPkt.WriteByte(2)
	burst := append(makeWireFrame(b, key, pingPkt), makeWireFrame(b, key, gwPkt)...)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		clientConn, serverConn := net.Pipe()
		a, _ := New(&Options{})
		a.Conn = clientConn
		a.IsEncrypted = true
		a.EncryptionKey = key

		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			a.serveConn(clientConn)
		}()
		errCh := make(chan error, 1)
		go func() {
			_ = serverConn.SetReadDeadline(time.Now().Add(5 * time.Second))
			for {
				resp, err := readWireFrame(serverConn, key)
				if err != nil {
					errCh <- err
					return
				}
				if resp.OpCode == opcode.C2SDeviceGateway {
					errCh <- nil
					return
				}
			}
		}()

		b.StartTimer()
		if _, err := serverConn.Write(burst); err != nil {
			b.Fatal(err)
		}
		if err := <-errCh; err != nil {
			b.Fatal(err)
		}
		b.StopTimer()

		_ = serverConn.Close()
		_ = clientConn.Close()
		<-serveDone
	}
}

func readPlainWireFrame(conn net.Conn) (packet.Packet, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return packet.Packet{}, err
	}
	size := int(binary.BigEndian.Uint16(hdr[0:2]))
	buf := make([]byte, 4+size)
	copy(buf[:4], hdr[:])
	if size > 0 {
		if _, err := io.ReadFull(conn, buf[4:]); err != nil {
			return packet.Packet{}, err
		}
	}
	var out packet.Packet
	out.Fill(buf)
	return out, nil
}

func TestFillPacketZeroCopyAndConsecutiveFrameReuse(t *testing.T) {
	t.Run("HeaderParityAndCapIsolation", func(t *testing.T) {
		for _, short := range [][]byte{nil, {1, 2, 3}} {
			got := fillPacketZeroCopy(short)
			if got.Size != 0 || got.OpCode != 0 || got.Index != 0 || len(got.Data) != 0 {
				t.Fatalf("fillPacketZeroCopy(%v) = %+v, want zero Packet", short, got)
			}
		}

		for _, n := range []int{0, 17, 4096} {
			var src packet.Packet
			src.New(opcode.S2CDeviceHandshake)
			if n > 0 {
				src.WriteBytes(bytes.Repeat([]byte{byte(n)}, n))
			}
			wire := src.GetBytes()

			sentinel := []byte{0xDE, 0xAD, 0xBE, 0xEF}
			raw := make([]byte, len(wire)+len(sentinel))
			copy(raw, wire)
			copy(raw[len(wire):], sentinel)

			var want packet.Packet
			want.Fill(raw[:len(wire)])
			got := fillPacketZeroCopy(raw[:len(wire)])

			if got.Size != want.Size || got.OpCode != want.OpCode || got.Index != 0 || !bytes.Equal(got.Data, want.Data) {
				t.Fatalf("n=%d parity mismatch: got=%+v want=%+v", n, got, want)
			}
			if cap(got.Data) != len(got.Data) {
				t.Fatalf("n=%d cap(Data)=%d want=%d", n, cap(got.Data), len(got.Data))
			}
			_ = append(got.Data, 0xFF)
			if !bytes.Equal(raw[len(wire):], sentinel) {
				t.Fatalf("n=%d append mutated trailing bytes: %x", n, raw[len(wire):])
			}
		}
	})

	t.Run("ConsecutiveFrameBufferReuse", func(t *testing.T) {
		key := bytes.Repeat([]byte{0x3C}, 32)
		challenges := [][]byte{
			bytes.Repeat([]byte{0xAA}, 512),
			bytes.Repeat([]byte{0xBB}, 32),
			bytes.Repeat([]byte{0xCC}, 10240),
			bytes.Repeat([]byte{0xDD}, 16),
		}

		for _, encrypted := range []bool{false, true} {
			encrypted := encrypted
			t.Run(fmt.Sprintf("encrypted=%v", encrypted), func(t *testing.T) {
				clientPipe, serverPipe := net.Pipe()
				a, err := New(&Options{})
				if err != nil {
					t.Fatal(err)
				}
				a.Conn = clientPipe
				a.IsEncrypted = encrypted
				a.EncryptionKey = key

				serveDone := make(chan struct{})
				go func() {
					defer close(serveDone)
					a.serveConn(clientPipe)
				}()

				writeErr := make(chan error, 1)
				go func() {
					for _, ch := range challenges {
						encChallenge, err := utils.EncryptAES(key, ch)
						if err != nil {
							writeErr <- err
							return
						}
						var p packet.Packet
						p.New(opcode.S2CDeviceHandshake)
						p.WriteBytes(encChallenge)

						var frame []byte
						if encrypted {
							frame = makeWireFrame(t, key, p)
						} else {
							frame = p.GetBytes()
						}
						if _, err := serverPipe.Write(frame); err != nil {
							writeErr <- err
							return
						}
					}
					writeErr <- nil
				}()

				_ = serverPipe.SetReadDeadline(time.Now().Add(5 * time.Second))
				for i, wantChallenge := range challenges {
					var (
						reply packet.Packet
						err   error
					)
					if encrypted {
						reply, err = readWireFrame(serverPipe, key)
					} else {
						reply, err = readPlainWireFrame(serverPipe)
					}
					if err != nil {
						t.Fatalf("frame %d read reply: %v", i, err)
					}
					if reply.OpCode != opcode.C2SDeviceHandshake {
						t.Fatalf("frame %d opcode=%d want=%d", i, reply.OpCode, opcode.C2SDeviceHandshake)
					}
					encReply, err := reply.ReadBytes()
					if err != nil {
						t.Fatalf("frame %d ReadBytes: %v", i, err)
					}
					decReply, err := utils.DecryptAES(key, encReply)
					if err != nil {
						t.Fatalf("frame %d DecryptAES: %v", i, err)
					}
					if !bytes.Equal(decReply, wantChallenge) {
						t.Fatalf("frame %d challenge mismatch: len=%d want=%d", i, len(decReply), len(wantChallenge))
					}
				}
				if err := <-writeErr; err != nil {
					t.Fatalf("writer: %v", err)
				}

				_ = serverPipe.Close()
				_ = clientPipe.Close()
				<-serveDone
			})
		}
	})
}
