package app

import (
	"crypto/tls"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type Tunnel struct {
	Type             int
	ConnectionUid    string
	TunnelIp         string
	TunnelPort       int
	DeviceHost       string
	DevicePort       int
	DeviceTlsEnabled byte

	ExitDeviceReceiverLoop chan bool
	ExitTunnelReceiverLoop chan bool

	DeviceDialerTimeout  int
	TunnelDialerTimeout  int
	TunnelSessionTimeout int

	BufferSize int
}

const defaultTunnelBufferSize = 32 * 1024

var (
	tunnelBufPool = sync.Pool{
		New: func() interface{} {
			b := make([]byte, defaultTunnelBufferSize)
			return &b
		},
	}

	sharedTunnelTLSConfig = &tls.Config{
		InsecureSkipVerify: true,
		ClientSessionCache: tls.NewLRUClientSessionCache(256),
	}
	sharedDeviceTLSConfig = &tls.Config{
		InsecureSkipVerify: true,
		ClientSessionCache: tls.NewLRUClientSessionCache(64),
	}
)

func normalizeBufferSize(size int) int {
	if size <= 0 {
		return defaultTunnelBufferSize
	}
	return size
}

func getBuffer(size int) (*[]byte, []byte) {
	size = normalizeBufferSize(size)
	if size > defaultTunnelBufferSize {
		return nil, make([]byte, size)
	}
	bp := tunnelBufPool.Get().(*[]byte)
	return bp, (*bp)[:size]
}

func putBuffer(bp *[]byte) {
	if bp != nil {
		tunnelBufPool.Put(bp)
	}
}

func copyWithBuffer(dst io.Writer, src io.Reader, buf []byte) error {
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			written := 0
			for written < nr {
				nw, werr := dst.Write(buf[written:nr])
				if nw > 0 {
					written += nw
				}
				if werr != nil {
					return werr
				}
				if nw == 0 {
					return io.ErrShortWrite
				}
			}
		}
		if rerr != nil {
			return rerr
		}
	}
}

type closeWriter interface {
	CloseWrite() error
}

func propagateHalfClose(dst net.Conn, closeBoth func()) {
	if cw, ok := dst.(closeWriter); ok {
		if err := cw.CloseWrite(); err == nil {
			return
		}
	}
	closeBoth()
}

func watchExitChannels(done <-chan struct{}, c1, c2 <-chan bool, closeBoth func()) {
	if c1 == nil && c2 == nil {
		return
	}
	go func() {
		select {
		case <-done:
			return
		case <-c1:
			closeBoth()
		case <-c2:
			closeBoth()
		}
	}()
}

func handleTcpTunnel(tunnel *Tunnel) {
	deviceAddr := net.JoinHostPort(tunnel.DeviceHost, strconv.Itoa(tunnel.DevicePort))
	tunnelAddr := net.JoinHostPort(tunnel.TunnelIp, strconv.Itoa(tunnel.TunnelPort))

	var err error
	var deviceConn net.Conn

	deviceConnDialer := net.Dialer{Timeout: time.Duration(tunnel.DeviceDialerTimeout) * time.Millisecond}

	if tunnel.DeviceTlsEnabled == 0 {
		deviceConn, err = deviceConnDialer.Dial("tcp", deviceAddr)
		if err != nil {
			return
		}
	} else {
		deviceConn, err = tls.DialWithDialer(&deviceConnDialer, "tcp", deviceAddr, sharedDeviceTLSConfig)
		if err != nil {
			return
		}
	}

	tunnelConnDialer := net.Dialer{Timeout: time.Duration(tunnel.TunnelDialerTimeout) * time.Millisecond}
	tunnelConn, err := tls.DialWithDialer(&tunnelConnDialer, "tcp", tunnelAddr, sharedTunnelTLSConfig)
	if err != nil {
		_ = deviceConn.Close()
		return
	}

	bufSize := normalizeBufferSize(tunnel.BufferSize)
	if _, err = tunnelConn.Write([]byte(tunnel.ConnectionUid)); err != nil {
		_ = tunnelConn.Close()
		_ = deviceConn.Close()
		return
	}

	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = deviceConn.Close()
			_ = tunnelConn.Close()
		})
	}
	defer closeBoth()

	if tunnel.ExitDeviceReceiverLoop != nil || tunnel.ExitTunnelReceiverLoop != nil {
		done := make(chan struct{})
		defer close(done)
		watchExitChannels(done, tunnel.ExitDeviceReceiverLoop, tunnel.ExitTunnelReceiverLoop, closeBoth)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		bp, buf := getBuffer(bufSize)
		defer putBuffer(bp)
		err := copyWithBuffer(tunnelConn, deviceConn, buf)
		if err == nil || err == io.EOF {
			propagateHalfClose(tunnelConn, closeBoth)
		} else {
			closeBoth()
		}
	}()

	go func() {
		defer wg.Done()
		bp, buf := getBuffer(bufSize)
		defer putBuffer(bp)
		err := copyWithBuffer(deviceConn, tunnelConn, buf)
		if err == nil || err == io.EOF {
			propagateHalfClose(deviceConn, closeBoth)
		} else {
			closeBoth()
		}
	}()

	wg.Wait()
}

func handleUdpTunnel(tunnel *Tunnel) {
	deviceAddr := net.JoinHostPort(tunnel.DeviceHost, strconv.Itoa(tunnel.DevicePort))
	tunnelAddr := net.JoinHostPort(tunnel.TunnelIp, strconv.Itoa(tunnel.TunnelPort))

	tunnelUdpAddr, err := net.ResolveUDPAddr("udp", tunnelAddr)
	if err != nil {
		return
	}

	deviceRemoteUdpAddr, err := net.ResolveUDPAddr("udp", deviceAddr)
	if err != nil {
		return
	}

	deviceConn, err := net.DialUDP("udp", nil, deviceRemoteUdpAddr)
	if err != nil {
		return
	}

	tunnelConn, err := net.DialUDP("udp", nil, tunnelUdpAddr)
	if err != nil {
		_ = deviceConn.Close()
		return
	}

	bufSize := normalizeBufferSize(tunnel.BufferSize)
	if _, err = tunnelConn.Write([]byte(tunnel.ConnectionUid)); err != nil {
		_ = tunnelConn.Close()
		_ = deviceConn.Close()
		return
	}

	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = deviceConn.Close()
			_ = tunnelConn.Close()
		})
	}

	done := make(chan struct{})
	defer close(done)
	watchExitChannels(done, tunnel.ExitDeviceReceiverLoop, tunnel.ExitTunnelReceiverLoop, closeBoth)

	timeout := time.Duration(tunnel.TunnelSessionTimeout) * time.Millisecond
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	start := time.Now()
	var lastActivity int64

	go func() {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		for {
			select {
			case <-done:
				return
			case <-timer.C:
				elapsed := time.Since(start) - time.Duration(atomic.LoadInt64(&lastActivity))
				if elapsed < 0 {
					elapsed = 0
				}
				if elapsed >= timeout {
					closeBoth()
					return
				}
				timer.Reset(timeout - elapsed)
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		defer closeBoth()
		bp, data := getBuffer(bufSize)
		defer putBuffer(bp)
		for {
			readLen, err := deviceConn.Read(data)
			if err != nil {
				return
			}
			if _, err = tunnelConn.Write(data[:readLen]); err != nil {
				return
			}
			atomic.StoreInt64(&lastActivity, int64(time.Since(start)))
		}
	}()

	go func() {
		defer wg.Done()
		defer closeBoth()
		bp, data := getBuffer(bufSize)
		defer putBuffer(bp)
		for {
			readLen, err := tunnelConn.Read(data)
			if err != nil {
				return
			}
			if _, err = deviceConn.Write(data[:readLen]); err != nil {
				return
			}
			atomic.StoreInt64(&lastActivity, int64(time.Since(start)))
		}
	}()

	wg.Wait()
}

func (tunnel *Tunnel) Start() {
	if tunnel.Type == 1 || tunnel.Type == 2 {
		handleTcpTunnel(tunnel)
	} else if tunnel.Type == 3 {
		handleUdpTunnel(tunnel)
	} else {
		// unsupported tunnel type
	}
}
