package app

import (
	"client/cog"
	"client/opcode"
	"client/terminal"
	"client/utils"
	"fmt"
	"github.com/cotunnel/packet"
	"github.com/inconshreveable/go-update"
	"github.com/monnand/dhkx"
	"github.com/orcaman/concurrent-map"
	"github.com/shirou/gopsutil/host"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync"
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

			var cache = make([]byte, 0)

			for {
				buffer := make([]byte, 8192)
				n, err := conn.Read(buffer)
				if err != nil {
					break
				}

				if n == 0 {
					break
				}

				data := buffer[0:n]

				cache = append(cache, data...)
				if len(cache) < 4 {
					continue
				}

				for {
					packetSize := (int16)((int16(cache[0]&0xFF) << 8) | int16(cache[1]&0xFF))
					if int(packetSize+4) > len(cache) {
						break
					}

					p := packet.Packet{}

					if app.IsEncrypted {
						decryptedPacketBytes, err := utils.DecryptAES(app.EncryptionKey, cache[4:packetSize+4])
						if err != nil {
							// clear cache
							cache = make([]byte, 0)
							break
						}

						p.Fill(decryptedPacketBytes)
						cog.PrintPacket(cog.DEBUG, 0, p.OpCode, decryptedPacketBytes)
					} else {
						p.Fill(cache[0 : packetSize+4])
						cog.PrintPacket(cog.DEBUG, 0, p.OpCode, cache[0:packetSize+4])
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
						app.S2CDevicePingHandler()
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

					cache = cache[packetSize+4:]
					if len(cache) == 0 {
						break
					}
				}
			}

			// Detach active terminal listeners on disconnect so output readers
			// stop writing to the closed socket while underlying sessions stay alive.
			for _, key := range app.Terminals.Keys() {
				if val, found := app.Terminals.Get(key); found {
					val.(*terminal.Terminal).DetachAll()
				}
			}

			if !app.SafeReconnect {
				cog.Print(cog.INFO, "The server was disconnected. The client will try to reconnect after 10 seconds.")
				time.Sleep(10 * time.Second)
			}

			// reset variables
			app.WriteMutex.Lock()
			app.Conn = nil
			app.IsEncrypted = false
			app.DHGroup = nil
			app.DHPrivateKey = nil
			app.EncryptionKey = make([]byte, 0)
			app.WriteMutex.Unlock()
		}
	}()

	return nil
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
			Type:                   int(tunnelType),
			ConnectionUid:          connectionUid,
			TunnelIp:               tunnelIp,
			TunnelPort:             tunnelPort,
			DeviceHost:             deviceHost,
			DevicePort:             devicePort,
			DeviceTlsEnabled:       deviceTlsEnabled,
			BufferSize:             bufferSize,
			ExitDeviceReceiverLoop: make(chan bool),
			ExitTunnelReceiverLoop: make(chan bool),
			DeviceDialerTimeout:    dealerTimeout,
			TunnelDialerTimeout:    dealerTimeout,
		}

		go tunnel.Start()

		fmt.Println(fmt.Sprintf("[%s]	%s	%s	%s", time.Now().Format("2006-01-02 15:04:05"), "TUNNEL", method, path))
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
			Type:                   int(tunnelType),
			ConnectionUid:          connectionUid,
			TunnelIp:               tunnelIp,
			TunnelPort:             tunnelPort,
			DeviceHost:             deviceHost,
			DevicePort:             devicePort,
			DeviceTlsEnabled:       deviceTlsEnabled,
			BufferSize:             bufferSize,
			ExitDeviceReceiverLoop: make(chan bool),
			ExitTunnelReceiverLoop: make(chan bool),
			DeviceDialerTimeout:    dealerTimeout,
			TunnelDialerTimeout:    dealerTimeout,
		}

		go tunnel.Start()

		fmt.Println(fmt.Sprintf("[%s]	%s	%s", time.Now().Format("2006-01-02 15:04:05"), "TUNNEL", "TCP"))

	} else if tunnelType == 3 {
		// udp tunnel we need read extra data

		sessionTimeout, err := p.ReadInteger()
		if err != nil {
			return
		}

		tunnel := Tunnel{
			Type:                   int(tunnelType),
			ConnectionUid:          connectionUid,
			TunnelIp:               tunnelIp,
			TunnelPort:             tunnelPort,
			DeviceHost:             deviceHost,
			DevicePort:             devicePort,
			DeviceTlsEnabled:       0,
			BufferSize:             bufferSize,
			ExitDeviceReceiverLoop: make(chan bool),
			ExitTunnelReceiverLoop: make(chan bool),
			TunnelSessionTimeout:   sessionTimeout,
		}

		go tunnel.Start()

		fmt.Println(fmt.Sprintf("[%s]	%s	%s", time.Now().Format("2006-01-02 15:04:05"), "TUNNEL", "UDP"))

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

	if rows <= 0 || cols <= 0 || rows > 32767 || cols > 32767 {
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

// hasIncompleteTrailingUTF8 reports whether b ends with a valid but incomplete
// multi-byte UTF-8 sequence (preventing single-byte blocking reads on invalid bytes).
func hasIncompleteTrailingUTF8(b []byte) bool {
	if len(b) == 0 || b[len(b)-1] < utf8.RuneSelf {
		return false
	}
	start := len(b) - 1
	for start > 0 && len(b)-start < utf8.UTFMax && (b[start]&0xC0) == 0x80 {
		start--
	}
	lead := b[start]
	if lead < 0xC2 || lead > 0xF4 {
		return false
	}
	tail := b[start:]
	for i := 1; i < len(tail); i++ {
		if (tail[i] & 0xC0) != 0x80 {
			return false
		}
	}
	return !utf8.FullRune(tail)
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
		defer func() {
			if cur, ok := thisTerminal.Listeners.Get(listener.Id); ok && cur == listener {
				thisTerminal.Listeners.Remove(listener.Id)
			}
		}()

		buff := make([]byte, 4096-utf8.UTFMax, 4096)
		for {
			n, err := listener.Read(buff)
			if err != nil {
				break
			}
			if n == 0 {
				continue
			}

			for extra := 0; extra < utf8.UTFMax-1 && n < cap(buff) && hasIncompleteTrailingUTF8(buff[:n]); extra++ {
				nr, rerr := listener.Read(buff[n : n+1])
				n += nr
				if rerr != nil {
					break
				}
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
		cog.Print(cog.ERROR, err.Error())
		return
	}

	app.Terminals.Set(newTerminal.Id, newTerminal)

	if cmd == nil {
		resp := packet.Packet{}
		resp.New(opcode.C2SDeviceCreateTerminal)
		resp.WriteString(newTerminal.Id)
		resp.WriteString(createdBy)
		app.Write(resp)
		return
	}

	go func() {
		time.Sleep(100 * time.Millisecond)

		utils.CmdExit(cmd)

		resp := packet.Packet{}
		resp.New(opcode.C2SDeviceCreateTerminal)
		resp.WriteString(newTerminal.Id)
		resp.WriteString(createdBy)
		app.Write(resp)
	}()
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
	activeIDs := make([]string, 0, len(terminalUIds)+app.Terminals.Count())
	seen := make(map[string]struct{}, len(terminalUIds)+app.Terminals.Count())

	for _, terminalUId := range terminalUIds {
		if existing, found := app.Terminals.Get(terminalUId); found {
			existing.(*terminal.Terminal).DetachAll()
		} else {
			app.Terminals.Set(terminalUId, &terminal.Terminal{TagName: TerminalTagName, Id: terminalUId, Listeners: cmap.New()})
		}
		if _, ok := seen[terminalUId]; !ok {
			seen[terminalUId] = struct{}{}
			activeIDs = append(activeIDs, terminalUId)
		}
	}

	for _, terminalUId := range app.Terminals.Keys() {
		if _, ok := seen[terminalUId]; ok {
			continue
		}
		val, found := app.Terminals.Get(terminalUId)
		if !found {
			continue
		}
		term := val.(*terminal.Terminal)
		if term.IsAlive() {
			term.DetachAll()
			seen[terminalUId] = struct{}{}
			activeIDs = append(activeIDs, terminalUId)
		} else {
			term.Close()
			app.Terminals.Remove(terminalUId)
		}
	}

	r := packet.Packet{}
	r.New(opcode.C2SDeviceTerminals)
	r.WriteInteger(len(activeIDs))

	for _, terminalUId := range activeIDs {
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

	handshakeBytes, err := utils.DecryptAES(app.EncryptionKey, serverHandshakeBytes)
	if err != nil {
		return
	}

	clientHandshakeBytes, err := utils.EncryptAES(app.EncryptionKey, handshakeBytes)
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

	app.EncryptionKey = computeKey.Bytes()

	if len(app.EncryptionKey) > 32 {
		app.EncryptionKey = app.EncryptionKey[:32]
	}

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

	if app.Conn == nil {
		return
	}

	packetBytes := p.GetBytes()

	cog.PrintPacket(cog.DEBUG, 1, p.OpCode, packetBytes)

	if app.IsEncrypted {

		encryptedPacketBytes, err := utils.EncryptAES(app.EncryptionKey, packetBytes)
		if err != nil {
			return
		}

		var size = len(encryptedPacketBytes)

		var ret []byte
		ret = append(ret, (byte)((size>>8)&0xFF))
		ret = append(ret, (byte)(size&0xFF))
		ret = append(ret, (byte)((0>>8)&0xFF))
		ret = append(ret, (byte)(0&0xFF))

		for i := 0; i < len(encryptedPacketBytes); i++ {
			ret = append(ret, encryptedPacketBytes[i])
		}

		app.Conn.Write(ret)
	} else {
		app.Conn.Write(packetBytes)
	}
}

func (app *App) Exit() {
	os.Exit(0)
}
