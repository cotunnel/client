package app

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"io/ioutil"
	"math/big"
	"net"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"
)

func newTestServerTLSConfig(tb testing.TB) *tls.Config {
	tb.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		tb.Fatalf("CreateCertificate: %v", err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}}
}

func splitHostPortInt(tb testing.TB, addr string) (string, int) {
	tb.Helper()
	h, pStr, err := net.SplitHostPort(addr)
	if err != nil {
		tb.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		tb.Fatalf("Atoi(%q): %v", pStr, err)
	}
	return h, p
}

func TestTcpTunnelBidirectionalAndHalfClose(t *testing.T) {
	t.Run("BidirectionalNonPowerOfTwoBuf", func(t *testing.T) {
		const size = 1 << 20
		const uid = "bidir-1mb"
		payloadA := bytes.Repeat([]byte("TUNNEL->DEV!"), size/12+1)[:size]
		payloadB := bytes.Repeat([]byte("DEV->TUNNEL?"), size/12+1)[:size]
		wantA, wantB := sha256.Sum256(payloadA), sha256.Sum256(payloadB)

		devLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer devLn.Close()
		tunLn, err := tls.Listen("tcp", "127.0.0.1:0", newTestServerTLSConfig(t))
		if err != nil {
			t.Fatal(err)
		}
		defer tunLn.Close()

		errCh := make(chan error, 4)
		var wg sync.WaitGroup
		wg.Add(2)

		runPeer := func(accept func() (net.Conn, error), readUID bool, send []byte, want [32]byte) {
			defer wg.Done()
			c, err := accept()
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()
			if readUID {
				uidBuf := make([]byte, len(uid))
				if _, err := io.ReadFull(c, uidBuf); err != nil || string(uidBuf) != uid {
					errCh <- fmt.Errorf("uid=(%q,%v)", uidBuf, err)
					return
				}
			}
			var ioWg sync.WaitGroup
			ioWg.Add(2)
			go func() {
				defer ioWg.Done()
				if _, err := c.Write(send); err != nil {
					errCh <- err
					return
				}
				if cw, ok := c.(closeWriter); ok {
					_ = cw.CloseWrite()
				}
			}()
			go func() {
				defer ioWg.Done()
				got := make([]byte, size)
				if _, err := io.ReadFull(c, got); err != nil {
					errCh <- err
					return
				}
				if sha256.Sum256(got) != want {
					errCh <- fmt.Errorf("sha256 mismatch")
				}
				var eof [1]byte
				_, _ = c.Read(eof[:])
			}()
			ioWg.Wait()
		}

		go runPeer(devLn.Accept, false, payloadB, wantA)
		go runPeer(tunLn.Accept, true, payloadA, wantB)

		devHost, devPort := splitHostPortInt(t, devLn.Addr().String())
		tunHost, tunPort := splitHostPortInt(t, tunLn.Addr().String())
		(&Tunnel{
			Type:                2,
			ConnectionUid:       uid,
			TunnelIp:            tunHost,
			TunnelPort:          tunPort,
			DeviceHost:          devHost,
			DevicePort:          devPort,
			DeviceDialerTimeout: 5000,
			TunnelDialerTimeout: 5000,
			BufferSize:          13107,
		}).Start()

		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatal(err)
			}
		}
	})

	t.Run("HalfCloseNoTruncation", func(t *testing.T) {
		const uid = "halfclose"
		req := []byte("GET /large HTTP/1.1\r\n\r\n")
		resp := bytes.Repeat([]byte("R"), 1<<20)
		wantHash := sha256.Sum256(resp)

		devLn, _ := net.Listen("tcp", "127.0.0.1:0")
		defer devLn.Close()
		tunLn, _ := tls.Listen("tcp", "127.0.0.1:0", newTestServerTLSConfig(t))
		defer tunLn.Close()

		errCh := make(chan error, 4)
		var wg sync.WaitGroup
		wg.Add(2)

		go func() {
			defer wg.Done()
			c, err := devLn.Accept()
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()
			gotReq, err := ioutil.ReadAll(c)
			if err != nil || !bytes.Equal(gotReq, req) {
				errCh <- fmt.Errorf("req=(%d,%v)", len(gotReq), err)
				return
			}
			if _, err := c.Write(resp); err != nil {
				errCh <- err
				return
			}
			if cw, ok := c.(closeWriter); ok {
				_ = cw.CloseWrite()
			}
		}()

		go func() {
			defer wg.Done()
			c, err := tunLn.Accept()
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()
			uidBuf := make([]byte, len(uid))
			if _, err := io.ReadFull(c, uidBuf); err != nil {
				errCh <- err
				return
			}
			if _, err := c.Write(req); err != nil {
				errCh <- err
				return
			}
			if cw, ok := c.(closeWriter); ok {
				_ = cw.CloseWrite()
			}
			gotResp := make([]byte, len(resp))
			if _, err := io.ReadFull(c, gotResp); err != nil {
				errCh <- err
				return
			}
			if sha256.Sum256(gotResp) != wantHash {
				errCh <- fmt.Errorf("resp sha256 mismatch")
			}
		}()

		devHost, devPort := splitHostPortInt(t, devLn.Addr().String())
		tunHost, tunPort := splitHostPortInt(t, tunLn.Addr().String())
		(&Tunnel{
			Type:                1,
			ConnectionUid:       uid,
			TunnelIp:            tunHost,
			TunnelPort:          tunPort,
			DeviceHost:          devHost,
			DevicePort:          devPort,
			DeviceDialerTimeout: 5000,
			TunnelDialerTimeout: 5000,
			BufferSize:          32 * 1024,
		}).Start()

		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestUdpTunnelForwardTimeoutAndNoLeak(t *testing.T) {
	devConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer devConn.Close()
	tunConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tunConn.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := devConn.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := devConn.WriteTo(append([]byte("ECHO:"), buf[:n]...), addr); err != nil {
				return
			}
		}
	}()

	tunErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		_ = tunConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, clientAddr, err := tunConn.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "udp-test-uid" {
			tunErr <- fmt.Errorf("uid=(%q,%v)", buf[:n], err)
			return
		}
		for i := 0; i < 20; i++ {
			msg := fmt.Sprintf("pkt-%02d", i)
			if _, err := tunConn.WriteTo([]byte(msg), clientAddr); err != nil {
				tunErr <- err
				return
			}
			n, _, err := tunConn.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "ECHO:"+msg {
				tunErr <- fmt.Errorf("echo #%d=(%q,%v)", i, buf[:n], err)
				return
			}
		}
		tunErr <- nil
	}()

	devHost, devPort := splitHostPortInt(t, devConn.LocalAddr().String())
	tunHost, tunPort := splitHostPortInt(t, tunConn.LocalAddr().String())
	start := time.Now()
	(&Tunnel{
		Type:                 3,
		ConnectionUid:        "udp-test-uid",
		TunnelIp:             tunHost,
		TunnelPort:           tunPort,
		DeviceHost:           devHost,
		DevicePort:           devPort,
		TunnelSessionTimeout: 150,
		BufferSize:           4096,
	}).Start()

	if err := <-tunErr; err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Fatalf("UDP tunnel exited too early: %v", elapsed)
	}

	// Verify idle UDP sessions do not leak timer/receiver goroutines.
	base := runtime.NumGoroutine()
	for i := 0; i < 5; i++ {
		(&Tunnel{
			Type:                 3,
			ConnectionUid:        fmt.Sprintf("leak-%d", i),
			TunnelIp:             tunHost,
			TunnelPort:           tunPort,
			DeviceHost:           devHost,
			DevicePort:           devPort,
			TunnelSessionTimeout: 15,
			BufferSize:           2048,
		}).Start()
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= base {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutine leak: base=%d now=%d", base, runtime.NumGoroutine())
}

func benchmarkTcpTunnelTransfer(b *testing.B, bufSize int) {
	const totalBytes = 1 << 20
	const uid = "bench-tcp-uid"
	payload := bytes.Repeat([]byte("0123456789abcdef"), totalBytes/16)

	devLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer devLn.Close()
	tunLn, _ := tls.Listen("tcp", "127.0.0.1:0", newTestServerTLSConfig(b))
	defer tunLn.Close()

	go func() {
		for {
			c, err := devLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write(payload)
				if cw, ok := conn.(closeWriter); ok {
					_ = cw.CloseWrite()
				}
				_, _ = io.Copy(ioutil.Discard, conn)
			}(c)
		}
	}()

	doneCh := make(chan error, 1)
	go func() {
		rxBuf := make([]byte, 64*1024)
		uidBuf := make([]byte, len(uid))
		for {
			c, err := tunLn.Accept()
			if err != nil {
				return
			}
			if _, err = io.ReadFull(c, uidBuf); err == nil {
				_, err = io.CopyBuffer(ioutil.Discard, c, rxBuf)
			}
			_ = c.Close()
			doneCh <- err
		}
	}()

	devHost, devPort := splitHostPortInt(b, devLn.Addr().String())
	tunHost, tunPort := splitHostPortInt(b, tunLn.Addr().String())

	b.SetBytes(totalBytes)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		(&Tunnel{
			Type:                2,
			ConnectionUid:       uid,
			TunnelIp:            tunHost,
			TunnelPort:          tunPort,
			DeviceHost:          devHost,
			DevicePort:          devPort,
			DeviceDialerTimeout: 2000,
			TunnelDialerTimeout: 2000,
			BufferSize:          bufSize,
		}).Start()
		if err := <-doneCh; err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTcpTunnelTransfer_1MB_Buf4K(b *testing.B)  { benchmarkTcpTunnelTransfer(b, 4096) }
func BenchmarkTcpTunnelTransfer_1MB_Buf32K(b *testing.B) { benchmarkTcpTunnelTransfer(b, 32*1024) }

func BenchmarkTcpTunnelShortLived(b *testing.B) {
	reqPayload := bytes.Repeat([]byte("GET / HTTP/1.1\r\n"), 256)
	respPayload := bytes.Repeat([]byte("X"), 16*1024)
	const uid = "bench-web-uid"

	devLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer devLn.Close()
	tunLn, _ := tls.Listen("tcp", "127.0.0.1:0", newTestServerTLSConfig(b))
	defer tunLn.Close()

	go func() {
		buf := make([]byte, len(reqPayload))
		for {
			c, err := devLn.Accept()
			if err != nil {
				return
			}
			if _, err := io.ReadFull(c, buf); err == nil {
				_, _ = c.Write(respPayload)
			}
			_ = c.Close()
		}
	}()

	doneCh := make(chan error, 1)
	go func() {
		uidBuf := make([]byte, len(uid))
		respBuf := make([]byte, len(respPayload))
		for {
			c, err := tunLn.Accept()
			if err != nil {
				return
			}
			if _, err = io.ReadFull(c, uidBuf); err == nil {
				if _, err = c.Write(reqPayload); err == nil {
					_, err = io.ReadFull(c, respBuf)
				}
			}
			_ = c.Close()
			doneCh <- err
		}
	}()

	devHost, devPort := splitHostPortInt(b, devLn.Addr().String())
	tunHost, tunPort := splitHostPortInt(b, tunLn.Addr().String())

	b.SetBytes(int64(len(reqPayload) + len(respPayload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		(&Tunnel{
			Type:                1,
			ConnectionUid:       uid,
			TunnelIp:            tunHost,
			TunnelPort:          tunPort,
			DeviceHost:          devHost,
			DevicePort:          devPort,
			DeviceDialerTimeout: 2000,
			TunnelDialerTimeout: 2000,
			BufferSize:          32 * 1024,
		}).Start()
		if err := <-doneCh; err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUdpTunnelForward_100Pkts(b *testing.B) {
	const uid = "bench-udp-uid"
	const numPkts = 100
	pkt := bytes.Repeat([]byte("U"), 1024)

	devConn, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer devConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := devConn.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := devConn.WriteTo(buf[:n], addr); err != nil {
				return
			}
		}
	}()

	tunConn, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer tunConn.Close()

	devHost, devPort := splitHostPortInt(b, devConn.LocalAddr().String())
	tunHost, tunPort := splitHostPortInt(b, tunConn.LocalAddr().String())
	rxBuf := make([]byte, 2048)

	b.SetBytes(int64(numPkts * 2 * len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		errCh := make(chan error, 1)
		go func() {
			_ = tunConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, clientAddr, err := tunConn.ReadFrom(rxBuf)
			if err != nil || string(rxBuf[:n]) != uid {
				errCh <- fmt.Errorf("uid=(%q,%v)", rxBuf[:n], err)
				return
			}
			for j := 0; j < numPkts; j++ {
				if _, err := tunConn.WriteTo(pkt, clientAddr); err != nil {
					errCh <- err
					return
				}
				if _, _, err := tunConn.ReadFrom(rxBuf); err != nil {
					errCh <- err
					return
				}
			}
			errCh <- nil
		}()

		(&Tunnel{
			Type:                 3,
			ConnectionUid:        uid,
			TunnelIp:             tunHost,
			TunnelPort:           tunPort,
			DeviceHost:           devHost,
			DevicePort:           devPort,
			TunnelSessionTimeout: 20,
			BufferSize:           2048,
		}).Start()
		if err := <-errCh; err != nil {
			b.Fatal(err)
		}
	}
}
