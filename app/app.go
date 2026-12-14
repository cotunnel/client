package app

import (
	"bufio"
	"client/cog"
	"client/opcode"
	"client/terminal"
	"client/utils"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"github.com/cotunnel/packet"
	"github.com/inconshreveable/go-update"
	"github.com/monnand/dhkx"
	"github.com/orcaman/concurrent-map"
	"github.com/shirou/gopsutil/host"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const Version = "1.1.1"
const TerminalTagName = "cotunnel"
const TerminalUIdSize = 4

type App struct {
	Options *Options

	Conn net.Conn

	DHGroup       *dhkx.DHGroup
	DHPrivateKey  *dhkx.DHKey
	EncryptionKey []byte

	IsLoggedIn  bool
	IsEncrypted bool

	Terminals cmap.ConcurrentMap

	WriteMutex sync.Mutex

	SafeReconnect bool

	cipherMu     sync.RWMutex
	cipherBlock  cipher.Block
	plainBuf     []byte
	writeBuf     []byte
	pingInFlight int32
}

func (app *App) setEncryptionKey(key []byte) {
	var block cipher.Block
	if len(key) > 0 {
		block, _ = aes.NewCipher(key)
	}
	app.cipherMu.Lock()
	app.EncryptionKey = key
	app.cipherBlock = block
	app.cipherMu.Unlock()
}

func (app *App) getCipherBlock() (cipher.Block, error) {
	app.cipherMu.RLock()
	block := app.cipherBlock
	app.cipherMu.RUnlock()
	if block != nil {
		return block, nil
	}
	app.cipherMu.Lock()
	defer app.cipherMu.Unlock()
	if app.cipherBlock == nil {
		block, err := aes.NewCipher(app.EncryptionKey)
		if err != nil {
			return nil, err
		}
		app.cipherBlock = block
	}
	return app.cipherBlock, nil
}

type Options struct {
	Key   string `hcl:"key"`
	Exit  bool   `hcl:"key"`
	Token string `hcl:"token"`
	Path  string `hcl:"path"`
}

func New(options *Options) (*App, error) {
	return &App{
		Options: options,

		DHGroup:       nil,
		DHPrivateKey:  nil,
		EncryptionKey: make([]byte, 0),

		Terminals: cmap.New(),

		SafeReconnect: false,
	}, nil
}

func (app *App) Run() error {

	go func() {

		for {
			conn, err := net.Dial("tcp", "server.cotunnel.com:17339")
			if err != nil {
				time.Sleep(1 * time.Second)
				continue
			}

			if !app.SafeReconnect {
				cog.Print(cog.INFO, "Connected to the server.")
			}

			app.WriteMutex.Lock()
			app.Conn = conn
			app.SafeReconnect = false
			app.WriteMutex.Unlock()

			app.serveConn(conn)
			_ = conn.Close()

			// Reset connection and encryption state immediately on disconnect so stale
			// background writes (e.g. an in-flight ping) cannot target the dead socket.
			app.WriteMutex.Lock()
			safeReconnect := app.SafeReconnect
			app.Conn = nil
			app.IsEncrypted = false
			app.DHGroup = nil
			app.DHPrivateKey = nil
			app.setEncryptionKey(nil)
			app.WriteMutex.Unlock()

			if !safeReconnect {
				cog.Print(cog.INFO, "The server was disconnected. The client will try to reconnect after 10 seconds.")
				time.Sleep(10 * time.Second)
			}
		}
	}()

	return nil
}

// fillPacketZeroCopy parses a framed packet header without copying the payload.
// The returned packet borrows data until the next frame read; handlers must copy
// any bytes retained asynchronously.
func fillPacketZeroCopy(data []byte) packet.Packet {
	if len(data) < 4 {
		return packet.Packet{}
	}
	return packet.Packet{
		Size:   int16(binary.BigEndian.Uint16(data[0:2])),
		OpCode: int16(binary.BigEndian.Uint16(data[2:4])),
		Data:   data[4:len(data):len(data)],
	}
}

func (app *App) serveConn(conn net.Conn) {
	reader := bufio.NewReaderSize(conn, 8192)
	frameBuf := make([]byte, 4+8192)

	for {
		if _, err := io.ReadFull(reader, frameBuf[:4]); err != nil {
			break
		}

		packetSize := int(binary.BigEndian.Uint16(frameBuf[0:2]))
		total := 4 + packetSize
		if total > cap(frameBuf) {
			grown := make([]byte, total)
			copy(grown[:4], frameBuf[:4])
			frameBuf = grown
		}
		frame := frameBuf[:total]
		if packetSize > 0 {
			if _, err := io.ReadFull(reader, frame[4:]); err != nil {
				break
			}
		}

		var p packet.Packet
		if app.IsEncrypted {
			block, err := app.getCipherBlock()
			if err != nil {
				continue
			}
			decryptedPacketBytes, err := utils.DecryptAESBlock(block, frame[4:])
			if err != nil || len(decryptedPacketBytes) < 4 {
				continue
			}

			p = fillPacketZeroCopy(decryptedPacketBytes)
			cog.PrintPacket(cog.DEBUG, 0, p.OpCode, decryptedPacketBytes)
		} else {
			p = fillPacketZeroCopy(frame)
			cog.PrintPacket(cog.DEBUG, 0, p.OpCode, frame)
		}

		switch p.OpCode {
		case opcode.S2CDeviceGateway:
			app.S2CDeviceGatewayHandler(p)
		case opcode.S2CDeviceSessionKey:
			app.S2CDeviceSessionKeyHandler(p)
		case opcode.S2CDeviceHandshake:
			app.S2CDeviceHandshakeHandler(p)
		case opcode.S2CDeviceHandshakeOK:
			app.S2CDeviceHandshakeOKHandler()
		case opcode.S2CDeviceRegister:
			app.S2CDeviceRegisterHandler(p)
		case opcode.S2CDeviceLogin:
			app.S2CDeviceLoginHandler(p)
		case opcode.S2CDevicePing:
			if atomic.CompareAndSwapInt32(&app.pingInFlight, 0, 1) {
				go func() {
					defer atomic.StoreInt32(&app.pingInFlight, 0)
					app.S2CDevicePingHandler()
				}()
			}
		case opcode.S2CDeviceCreateTerminal:
			app.S2CDeviceCreateTerminalHandler(p)
		case opcode.S2CDeviceDeleteTerminal:
			app.S2CDeviceDeleteTerminalHandler(p)
		case opcode.S2CDeviceAttachTerminal:
			app.S2CDeviceAttachTerminalHandler(p)
		case opcode.S2CDeviceWriteTerminal:
			app.S2CDeviceWriteTerminalHandler(p)
		case opcode.S2CDeviceResizeTerminal:
			app.S2CDeviceResizeTerminalHandler(p)
		case opcode.S2CDeviceDetachTerminal:
			app.S2CDeviceDetachTerminalHandler(p)
		case opcode.S2CDeviceTunnel:
			app.S2CDeviceTunnelHandler(p)
		default:
		}
	}
}

func (app *App) S2CDeviceTunnelHandler(p packet.Packet) {

	tunnelType, err := p.ReadByte()
	if err != nil {
		return
	}

	connectionUid, err := p.ReadString()
	if err != nil {
		return
	}

	tunnelIp, err := p.ReadString()
	if err != nil {
		return
	}

	tunnelPort, err := p.ReadInteger()
	if err != nil {
		return
	}

	deviceHost, err := p.ReadString()
	if err != nil {
		return
	}

	devicePort, err := p.ReadInteger()
	if err != nil {
		return
	}

	bufferSize, err := p.ReadInteger()
	if err != nil {
		return
	}

	if tunnelType == 1 {
		// web tunnel we need read extra data

		deviceTlsEnabled, err := p.ReadByte()
		if err != nil {
			return
		}

		dealerTimeout, err := p.ReadInteger()
		if err != nil {
			return
		}

		method, err := p.ReadString()
		if err != nil {
			return
		}

		_, err = p.ReadString()
		if err != nil {
			return
		}

		path, err := p.ReadString()
		if err != nil {
			return
		}

		tunnel := Tunnel{
			Type:                int(tunnelType),
			ConnectionUid:       connectionUid,
			TunnelIp:            tunnelIp,
			TunnelPort:          tunnelPort,
			DeviceHost:          deviceHost,
			DevicePort:          devicePort,
			DeviceTlsEnabled:    deviceTlsEnabled,
			BufferSize:          bufferSize,
			DeviceDialerTimeout: dealerTimeout,
			TunnelDialerTimeout: dealerTimeout,
		}

		go tunnel.Start()

		fmt.Printf("[%s]	%s	%s	%s\n", time.Now().Format("2006-01-02 15:04:05"), "TUNNEL", method, path)
	} else if tunnelType == 2 {
		// tcp tunnel we need read extra data

		deviceTlsEnabled, err := p.ReadByte()
		if err != nil {
			return
		}

		dealerTimeout, err := p.ReadInteger()
		if err != nil {
			return
		}

		tunnel := Tunnel{
			Type:                int(tunnelType),
			ConnectionUid:       connectionUid,
			TunnelIp:            tunnelIp,
			TunnelPort:          tunnelPort,
			DeviceHost:          deviceHost,
			DevicePort:          devicePort,
			DeviceTlsEnabled:    deviceTlsEnabled,
			BufferSize:          bufferSize,
			DeviceDialerTimeout: dealerTimeout,
			TunnelDialerTimeout: dealerTimeout,
		}

		go tunnel.Start()

		fmt.Printf("[%s]	%s	%s\n", time.Now().Format("2006-01-02 15:04:05"), "TUNNEL", "TCP")

	} else if tunnelType == 3 {
		// udp tunnel we need read extra data

		sessionTimeout, err := p.ReadInteger()
		if err != nil {
			return
		}

		tunnel := Tunnel{
			Type:                 int(tunnelType),
			ConnectionUid:        connectionUid,
			TunnelIp:             tunnelIp,
			TunnelPort:           tunnelPort,
			DeviceHost:           deviceHost,
			DevicePort:           devicePort,
			DeviceTlsEnabled:     0,
			BufferSize:           bufferSize,
			TunnelSessionTimeout: sessionTimeout,
		}

		go tunnel.Start()

		fmt.Printf("[%s]	%s	%s\n", time.Now().Format("2006-01-02 15:04:05"), "TUNNEL", "UDP")

	} else {
		// we don't support another tunnel types yet
		return
	}
}

func (app *App) S2CDeviceResizeTerminalHandler(p packet.Packet) {

	terminalUId, err := p.ReadString()
	if err != nil {
		return
	}

	thisTerminal := app.GetTerminal(terminalUId)
	if thisTerminal == nil {
		return
	}

	listenerId, err := p.ReadString()
	if err != nil {
		return
	}

	listener, found := thisTerminal.Listeners.Get(listenerId)
	if !found {
		return
	}

	rows, err := p.ReadInteger()
	if err != nil {
		return
	}

	cols, err := p.ReadInteger()
	if err != nil {
		return
	}

	listener.(*terminal.Listener).Pty.SetSize(uint16(rows), uint16(cols))
}

func (app *App) S2CDeviceWriteTerminalHandler(p packet.Packet) {

	terminalUId, err := p.ReadString()
	if err != nil {
		return
	}

	thisTerminal := app.GetTerminal(terminalUId)
	if thisTerminal == nil {
		return
	}

	listenerId, err := p.ReadString()
	if err != nil {
		return
	}

	listener, found := thisTerminal.Listeners.Get(listenerId)
	if !found {
		return
	}

	buff, err := p.ReadBytes()
	if err != nil {
		return
	}

	listener.(*terminal.Listener).Write(buff)
}

func (app *App) S2CDeviceAttachTerminalHandler(p packet.Packet) {

	terminalUId, err := p.ReadString()
	if err != nil {
		return
	}

	thisTerminal := app.GetTerminal(terminalUId)
	if thisTerminal == nil {
		return
	}

	listenerId, err := p.ReadString()
	if err != nil {
		return
	}

	_, found := thisTerminal.Listeners.Get(listenerId)
	if found {
		return
	}

	listener, err := thisTerminal.Attach(listenerId)
	if err != nil {
		return
	}

	thisTerminal.Listeners.Set(listenerId, listener)

	r := packet.Packet{}
	r.New(opcode.C2SDeviceAttachTerminal)
	r.WriteString(thisTerminal.Id)
	r.WriteString(listener.Id)
	app.Write(r)

	go func() {
		buff := make([]byte, 4096-utf8.UTFMax, 4096)
		for {
			n, err := listener.Pty.Master.Read(buff)
			if err != nil {
				break
			}

			for n < cap(buff)-1 {
				rn, _ := utf8.DecodeLastRune(buff[:n])
				if rn != utf8.RuneError {
					break
				}
				if _, err := listener.Pty.Master.Read(buff[n : n+1]); err != nil {
					break
				}
				n++
			}

			r := packet.Packet{}
			r.New(opcode.C2SDeviceReadTerminal)
			r.WriteString(thisTerminal.Id)
			r.WriteString(listener.Id)
			r.WriteBytes(terminal.FilterInvalidUTF8(buff[:n]))
			app.Write(r)
		}
	}()
}

func (app *App) S2CDeviceDetachTerminalHandler(p packet.Packet) {

	terminalUId, err := p.ReadString()
	if err != nil {
		return
	}

	thisTerminal := app.GetTerminal(terminalUId)
	if thisTerminal == nil {
		return
	}

	listenerId, err := p.ReadString()
	if err != nil {
		return
	}

	listener, found := thisTerminal.Listeners.Get(listenerId)
	if !found {
		return
	}

	thisTerminal.Listeners.Remove(listenerId)
	listener.(*terminal.Listener).Close()

	r := packet.Packet{}
	r.New(opcode.C2SDeviceDetachTerminal)
	r.WriteString(thisTerminal.Id)
	r.WriteString(listener.(*terminal.Listener).Id)
	app.Write(r)
}

func (app *App) S2CDeviceDeleteTerminalHandler(p packet.Packet) {

	terminalUId, err := p.ReadString()
	if err != nil {
		return
	}

	thisTerminal := app.GetTerminal(terminalUId)
	if thisTerminal == nil {
		return
	}

	app.DeleteTerminal(thisTerminal.Id)

	r := packet.Packet{}
	r.New(opcode.C2SDeviceDeleteTerminal)
	r.WriteString(thisTerminal.Id)
	app.Write(r)
}

func (app *App) S2CDeviceCreateTerminalHandler(p packet.Packet) {

	createdBy, err := p.ReadString()
	if err != nil {
		return
	}

	terminalId := ""
	// Create terminal id (check already exists?)
	for {
		terminalId = utils.RandomNumbers(TerminalUIdSize)
		if app.GetTerminal(terminalId) == nil {
			break
		}
	}

	newTerminal, cmd, err := terminal.Create(TerminalTagName, terminalId)
	if err != nil {
		return
	}

	go func() {
		time.Sleep(100 * time.Millisecond)

		utils.CmdExit(cmd)

		p := packet.Packet{}
		p.New(opcode.C2SDeviceCreateTerminal)
		p.WriteString(newTerminal.Id)
		p.WriteString(createdBy)
		app.Write(p)
	}()

	app.Terminals.Set(newTerminal.Id, newTerminal)
}

func (app *App) S2CDevicePingHandler() {

	// Get memory usage
	_, _, memoryUsedPercent := utils.GetMemoryUsage()

	// Get disk usage
	diskStatus := utils.GetDiskUsage()

	// Get cpu usage
	cpuUsage := utils.GetCpuUsage()

	// Response
	p := packet.Packet{}
	p.New(opcode.C2SDevicePing)
	p.WriteInteger(diskStatus.Used)
	p.WriteInteger(int(memoryUsedPercent * 100))
	p.WriteInteger(int(cpuUsage))
	app.Write(p)
}

func (app *App) S2CDeviceLoginHandler(p packet.Packet) {

	loginStatus, err := p.ReadByte()
	if err != nil {
		return
	}

	if loginStatus > 0 {
		if loginStatus == 4 {

			versionNumber, err := p.ReadString()
			if err != nil {
				cog.Print(cog.ERROR, "Login failed. Try again later.")
				app.Exit()
				return
			}

			if app.Update(versionNumber) {
				os.Exit(0)
			} else {
				app.Conn.Close()
				return
			}

		} else {
			cog.Print(cog.ERROR, "Login failed. Try again later.")
			app.Exit()
			return
		}
	}

	terminalUIds := utils.GetTerminals(TerminalTagName, TerminalUIdSize)

	r := packet.Packet{}
	r.New(opcode.C2SDeviceTerminals)
	r.WriteInteger(len(terminalUIds))

	for _, terminalUId := range terminalUIds {
		app.Terminals.Set(terminalUId, &terminal.Terminal{TagName: TerminalTagName, Id: terminalUId, Listeners: cmap.New()})
		r.WriteString(terminalUId)
	}

	// Send active terminals to server
	app.Write(r)
}

func (app *App) S2CDeviceRegisterHandler(p packet.Packet) {

	status, err := p.ReadByte()
	if err != nil {
		return
	}

	if status == 0 {
		// registration success
		tokenString, err := p.ReadString()
		if err != nil {
			return
		}

		// remove if exists
		os.Remove(app.Options.Path + "/cotunnel.key")

		f, err := os.Create(app.Options.Path + "/cotunnel.key")
		if err != nil {
			cog.Print(cog.ERROR, err.Error())
			cog.Print(cog.ERROR, "Registration failed. Try again later.")
			app.Exit()
			return
		}

		defer f.Close()

		_, err = f.Write([]byte(tokenString))
		if err != nil {
			cog.Print(cog.ERROR, err.Error())
			cog.Print(cog.ERROR, "Registration failed. Try again later.")
			app.Exit()
			return
		}

		if app.Options.Exit {
			cog.Print(cog.INFO, "Successfully registered.")
			app.Exit()
			return
		} else {
			cog.Print(cog.INFO, "Successfully registered and working now.")
			app.Options.Token = tokenString
			app.Options.Key = ""
			app.SafeReconnect = true
			app.Conn.Close()
		}
	} else if status == 1 {
		cog.Print(cog.ERROR, "Registration failed. Try again later.")
		app.Exit()
	} else if status == 2 {
		cog.Print(cog.ERROR, "Invalid key. Try again later.")
		app.Exit()
	} else if status == 3 {
		cog.Print(cog.ERROR, "You can't add a free device to your account.")
		app.Exit()
	} else if status == 4 {
		cog.Print(cog.ERROR, "Insufficient funds. Please visit billing page.")
		app.Exit()
	}
}

func (app *App) S2CDeviceHandshakeOKHandler() {

	app.WriteMutex.Lock()
	app.IsEncrypted = true
	app.WriteMutex.Unlock()

	if len(app.Options.Key) > 0 {
		// Register
		p := packet.Packet{}
		p.New(opcode.C2SDeviceRegister)
		p.WriteString(app.Options.Key)

		hostInfoStat, _ := host.Info()

		p.WriteString(hostInfoStat.Hostname)
		p.WriteString(hostInfoStat.OS)
		p.WriteString(runtime.GOARCH)
		p.WriteString(hostInfoStat.Platform)
		p.WriteString(hostInfoStat.PlatformVersion)

		_, totalMemoryTotal, _ := utils.GetMemoryUsage()
		p.WriteInteger(totalMemoryTotal)

		diskUsage := utils.GetDiskUsage()
		p.WriteInteger(diskUsage.All)

		app.Write(p)
	} else if len(app.Options.Token) > 0 {

		// Login
		p := packet.Packet{}
		p.New(opcode.C2SDeviceLogin)
		p.WriteString(Version)
		p.WriteString(app.Options.Token)
		app.Write(p)
	} else {
		os.Exit(1)
	}
}

func (app *App) S2CDeviceHandshakeHandler(p packet.Packet) {

	serverHandshakeBytes, err := p.ReadBytes()
	if err != nil {
		return
	}

	block, err := app.getCipherBlock()
	if err != nil {
		return
	}

	handshakeBytes, err := utils.DecryptAESBlock(block, serverHandshakeBytes)
	if err != nil {
		return
	}

	clientHandshakeBytes, err := utils.EncryptAESBlock(block, nil, handshakeBytes)
	if err != nil {
		return
	}

	s := packet.Packet{}
	s.New(opcode.C2SDeviceHandshake)
	s.WriteBytes(clientHandshakeBytes)
	app.Write(s)
}

func (app *App) S2CDeviceSessionKeyHandler(p packet.Packet) {

	serverPubKeyBytes, err := p.ReadBytes()
	if err != nil {
		return
	}

	app.DHGroup, err = dhkx.GetGroup(0)
	if err != nil {
		return
	}

	app.DHPrivateKey, err = app.DHGroup.GeneratePrivateKey(nil)
	if err != nil {
		return
	}

	pub := app.DHPrivateKey.Bytes()

	serverPubKey := dhkx.NewPublicKey(serverPubKeyBytes)

	computeKey, err := app.DHGroup.ComputeKey(serverPubKey, app.DHPrivateKey)
	if err != nil {
		return
	}

	key := computeKey.Bytes()
	if len(key) > 32 {
		key = key[:32]
	}
	app.setEncryptionKey(key)

	s := packet.Packet{}
	s.New(opcode.C2SDeviceSessionOK)
	s.WriteBytes(pub)
	app.Write(s)
}

func (app *App) S2CDeviceGatewayHandler(p packet.Packet) {

	status, err := p.ReadByte()
	if err != nil {
		return
	}

	if status == 1 {

	} else if status == 2 {
		s := packet.Packet{}
		s.New(opcode.C2SDeviceGateway)
		app.Write(s)
	}

}

func (app *App) GetTerminal(terminalUId string) *terminal.Terminal {
	thisTerminal, found := app.Terminals.Get(terminalUId)
	if !found {
		return nil
	}

	return thisTerminal.(*terminal.Terminal)
}

func (app *App) DeleteTerminal(terminalUId string) {

	thisTerminal, found := app.Terminals.Get(terminalUId)
	if !found {
		return
	}

	thisTerminal.(*terminal.Terminal).Close()
	app.Terminals.Remove(terminalUId)
}

func (app *App) Update(versionNumber string) bool {

	cog.Print(cog.INFO, "Updating the client...")

	binaryName := "cotunnel"

	if runtime.GOOS == "windows" {
		binaryName += ".exe"
	}

	updateUrl := fmt.Sprintf("https://s3.amazonaws.com/cotunnel/client/build/%s/%s/%s/%s", versionNumber, runtime.GOOS, runtime.GOARCH, binaryName)

	resp, err := http.Get(updateUrl)
	if err != nil {
		cog.Print(cog.ERROR, err.Error())
		cog.Print(cog.ERROR, "Update failed.")
		return false
	}

	if resp.StatusCode != 200 {
		cog.Print(cog.ERROR, "Update failed.")
		return false
	}

	err = update.Apply(resp.Body, update.Options{})
	if err != nil {
		cog.Print(cog.ERROR, "Update failed.")
		return false
	}

	if err := utils.CmdRestart(); err != nil {
		cog.Print(cog.ERROR, "Update failed. You should restart the app.")
		return true
	}

	return true
}

func (app *App) Write(p packet.Packet) {

	app.WriteMutex.Lock()
	defer app.WriteMutex.Unlock()

	conn := app.Conn
	if conn == nil {
		return
	}

	n := len(p.Data)
	plainLen := 4 + n
	if cap(app.plainBuf) < plainLen {
		app.plainBuf = make([]byte, plainLen)
	} else {
		app.plainBuf = app.plainBuf[:plainLen]
	}
	binary.BigEndian.PutUint16(app.plainBuf[0:2], uint16(n))
	binary.BigEndian.PutUint16(app.plainBuf[2:4], uint16(p.OpCode))
	copy(app.plainBuf[4:], p.Data)

	cog.PrintPacket(cog.DEBUG, 1, p.OpCode, app.plainBuf)

	if app.IsEncrypted {
		block, err := app.getCipherBlock()
		if err != nil {
			return
		}

		encLen := aes.BlockSize + plainLen
		totalLen := 4 + encLen
		if cap(app.writeBuf) < totalLen {
			app.writeBuf = make([]byte, 4, totalLen)
		} else {
			app.writeBuf = app.writeBuf[:4]
		}
		binary.BigEndian.PutUint16(app.writeBuf[0:2], uint16(encLen))
		app.writeBuf[2] = 0
		app.writeBuf[3] = 0

		encrypted, err := utils.EncryptAESBlock(block, app.writeBuf, app.plainBuf)
		if err != nil {
			return
		}
		app.writeBuf = encrypted

		_, _ = conn.Write(app.writeBuf)
	} else {
		_, _ = conn.Write(app.plainBuf)
	}
}

func (app *App) Exit() {
	os.Exit(0)
}
