package chclient

import (
	"bytes"
	"encoding/base64"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jpillora/chisel/share/settings"
	"golang.org/x/crypto/ssh"
)

const (
	yunshuDefaultLine          = "ia"
	yunshuDefaultProtocol      = "sec_tunnel"
	yunshuDefaultConfigVersion = "sec-tunnel-v1"
	yunshuDefaultClientVersion = "SSH-sec-tunnel-v1-client"
	yunshuDefaultSNI           = "sp.eagleyun.cn"
	yunshuDefaultSource        = "microsocks"
	yunshuDefaultUserAttr      = `{}`
	yunshuDefaultExtraInfo     = `{"bypass_adv_policy":false,"pa_conn_groups":[],"acc_conn_groups":[]}`
	yunshuUDPSourceB64         = "dWRw"
	yunshuICMPSourceB64        = "aWNtcA=="
	yunshuFlowQueueSize        = 64
)

var yunshuTunnelRemotes = settings.Remotes{
	{LocalProto: "tcp", LocalHost: "127.0.0.1", LocalPort: "40000"},
	{LocalProto: "udp", LocalHost: "127.0.0.1", LocalPort: "40001"},
	{LocalProto: "icmp", LocalHost: "127.0.0.1", LocalPort: "40002"},
}

// yunshuPacket matches the gob struct expected by Yunshu POP UDP/DNS/ICMPv4 channels.
type yunshuPacket struct {
	IsProbe bool
	PktType string
	Src     string
	Dst     string
	Opt     []byte
	Hdr     []byte
	Payload []byte
}

// YunshuConfig enables EagleCloud's Chisel-derived wire protocol on a Client.
// Unset fields fall back to the wire values observed from the Linux client.
type YunshuConfig struct {
	// Token is the raw control-plane JWT sent in the __Host-brizoo-token cookie.
	Token string
	// Line selects the tunnel line ("ia", "ga", "pa", or "an"; "an" is rewritten
	// to "pa" on the wire to match libtunnel.so). Defaults to "ia".
	Line string
	// ProtocolVersion sets the WebSocket subprotocol. Defaults to "sec_tunnel";
	// set to "none" to omit Sec-WebSocket-Protocol.
	ProtocolVersion string
	// ConfigVersion sets settings.Config.Version. Defaults to "sec-tunnel-v1".
	ConfigVersion string
	// ClientVersion sets the SSH client banner. Defaults to "SSH-sec-tunnel-v1-client".
	ClientVersion string
	// UserAttr is the JSON payload for the post-config "user_attr" SSH request.
	// Defaults to "{}".
	UserAttr json.RawMessage
	// ExtraInfo is the JSON payload for the "extra_info" SSH request.
	// Defaults to empty PA/GA connection groups.
	ExtraInfo json.RawMessage
	// Source is the base64-encoded source tag in TCP tunnel ExtraData.
	// Defaults to "microsocks".
	Source string
}

type yunshuDialect struct {
	token           string
	line            string
	protocolVersion string
	configVersion   string
	clientVersion   string
	userAttr        []byte
	extraInfo       []byte
	sourceB64       string

	udpMux  *yunshuMux
	icmpMux *yunshuMux
}

func newYunshuDialect(c *YunshuConfig) (*yunshuDialect, error) {
	token := strings.TrimSpace(c.Token)
	if token == "" {
		return nil, errors.New("yunshu token is required")
	}
	line := c.Line
	if line == "" {
		line = yunshuDefaultLine
	}
	if strings.ContainsAny(line, ", \t\r\n") {
		return nil, fmt.Errorf("invalid yunshu line %q", line)
	}
	protocolVersion := c.ProtocolVersion
	if protocolVersion == "" {
		protocolVersion = yunshuDefaultProtocol
	}
	configVersion := c.ConfigVersion
	if configVersion == "" {
		configVersion = yunshuDefaultConfigVersion
	}
	clientVersion := c.ClientVersion
	if clientVersion == "" {
		clientVersion = yunshuDefaultClientVersion
	}
	source := c.Source
	if source == "" {
		source = yunshuDefaultSource
	}
	userAttr := bytes.TrimSpace(c.UserAttr)
	if len(userAttr) == 0 {
		userAttr = []byte(yunshuDefaultUserAttr)
	} else if !json.Valid(userAttr) {
		return nil, errors.New("invalid yunshu user_attr JSON")
	}
	extraInfo := bytes.TrimSpace(c.ExtraInfo)
	if len(extraInfo) == 0 {
		extraInfo = []byte(yunshuDefaultExtraInfo)
	} else if !json.Valid(extraInfo) {
		return nil, errors.New("invalid yunshu extra_info JSON")
	}
	y := &yunshuDialect{
		token:           token,
		line:            line,
		protocolVersion: protocolVersion,
		configVersion:   configVersion,
		clientVersion:   clientVersion,
		userAttr:        append([]byte(nil), userAttr...),
		extraInfo:       append([]byte(nil), extraInfo...),
		sourceB64:       base64.StdEncoding.EncodeToString([]byte(source)),
	}
	wire := y.wireLine()
	y.udpMux = newYunshuMux(fmt.Sprintf("%s,udp,0.0.0.0,0,%s", wire, yunshuUDPSourceB64), true)
	y.icmpMux = newYunshuMux(fmt.Sprintf("%s,icmpv4,0.0.0.0,0,%s", wire, yunshuICMPSourceB64), false)
	return y, nil
}

func (y *yunshuDialect) headers(base http.Header) http.Header {
	h := base.Clone()
	if h == nil {
		h = make(http.Header)
	}
	if h.Get("Cookie") == "" {
		h.Set("Cookie", "__Host-brizoo-token="+y.token)
	}
	if h.Get("DeviceType") == "" {
		h.Set("DeviceType", "linux")
	}
	return h
}

func (y *yunshuDialect) subprotocols() []string {
	if y.protocolVersion == "none" {
		return nil
	}
	return []string{y.protocolVersion}
}

func (y *yunshuDialect) validateRemote(r *settings.Remote) error {
	if r.Reverse || r.Socks || r.LocalProto != "tcp" || r.RemoteProto != "tcp" {
		return fmt.Errorf("yunshu mode does not support remote %q (only direct TCP and stdio remotes are supported)", r.String())
	}
	if _, _, err := splitYunshuHostPort(r.Remote()); err != nil {
		return err
	}
	return nil
}

func (y *yunshuDialect) handshake(sshConn ssh.Conn) error {
	payload := settings.EncodeConfig(settings.Config{
		Version: y.configVersion,
		Remotes: yunshuTunnelRemotes,
	})
	_, configErr, err := sshConn.SendRequest("config", true, payload)
	if err != nil {
		return err
	}
	if len(configErr) > 0 {
		return errors.New(strings.TrimSpace(string(configErr)))
	}
	ok, reply, err := sshConn.SendRequest("user_attr", true, y.userAttr)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("user_attr rejected: %s", strings.TrimSpace(string(reply)))
	}
	if _, _, err := sshConn.SendRequest("extra_info", false, y.extraInfo); err != nil {
		return err
	}
	return nil
}

// wireLine returns the tunnel slot sent on the wire; libtunnel.so rewrites the
// anonymous "an" slot to "pa" across TCP and datagram framing.
func (y *yunshuDialect) wireLine() string {
	if y.line == "an" {
		return "pa"
	}
	return y.line
}

func (y *yunshuDialect) udpPacketDst(host, port string) string {
	return fmt.Sprintf("%s,udp,%s,%s,%s", y.wireLine(), host, port, yunshuUDPSourceB64)
}

// bindSSH sets the connection carrying datagrams, or nil while disconnected.
func (y *yunshuDialect) bindSSH(conn ssh.Conn) {
	y.udpMux.bind(conn)
	y.icmpMux.bind(conn)
}

func (y *yunshuDialect) wrapSSH(sshConn ssh.Conn) ssh.Conn {
	return &yunshuSSHConn{Conn: sshConn, dialect: y}
}

type yunshuSSHConn struct {
	ssh.Conn
	dialect *yunshuDialect
}

func (c *yunshuSSHConn) OpenChannel(name string, data []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	if name != "chisel" {
		return c.Conn.OpenChannel(name, data)
	}
	return c.dialect.openTCPChannel(c.Conn, string(data))
}

func splitYunshuHostPort(address string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(address)
	if err != nil {
		return "", "", err
	}
	if host == "" || port == "" || strings.ContainsAny(host+port, ", \t\r\n") {
		return "", "", fmt.Errorf("invalid yunshu target address %q", address)
	}
	return host, port, nil
}

func (y *yunshuDialect) openTCPChannel(sshConn ssh.Conn, address string) (ssh.Channel, <-chan *ssh.Request, error) {
	host, port, err := splitYunshuHostPort(address)
	if err != nil {
		return nil, nil, err
	}
	extra := fmt.Sprintf("%s,tcp,%s,%s,%s", y.wireLine(), host, port, y.sourceB64)
	return sshConn.OpenChannel("tunnel", []byte(extra))
}

func (y *yunshuDialect) listenPacket() (net.PacketConn, error) {
	y.udpMux.mu.Lock()
	err := y.udpMux.openChannel()
	y.udpMux.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &yunshuPacketConn{
		conn:    y.udpMux.newFlow("udp", "", "", ""),
		dialect: y,
	}, nil
}

// dialDatagram registers a flow without waiting for a connection.
func (y *yunshuDialect) dialDatagram(network, address string) (net.Conn, error) {
	var (
		mux     *yunshuMux
		pktType string
		dst     string
	)
	switch network {
	case "udp":
		host, port, err := splitYunshuHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid udp address %q", address)
		}
		mux = y.udpMux
		dst = y.udpPacketDst(host, port)
	case "icmp4":
		host := strings.TrimSpace(address)
		if host == "" || strings.ContainsAny(host, ", \t\r\n") {
			return nil, fmt.Errorf("invalid icmp4 host %q", address)
		}
		mux = y.icmpMux
		pktType = "icmpv4"
		dst = fmt.Sprintf("%s,icmpv4,%s,,%s", y.wireLine(), host, yunshuICMPSourceB64)
	default:
		return nil, net.UnknownNetworkError(network)
	}
	// Opening the channel here keeps its round trip out of the first ping's RTT.
	mux.mu.Lock()
	err := mux.openChannel()
	mux.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return mux.newFlow(network, pktType, dst, address), nil
}

type yunshuDatagram struct {
	addr    net.Addr
	payload []byte
}

// parseYunshuUDPDst parses reply pkt.Dst ("<slot>,udp,<host>,<port>,dWRw") into
// a *net.UDPAddr for IP literals or yunshuAddr for hostnames.
func parseYunshuUDPDst(dst string) (net.Addr, bool) {
	parts := strings.Split(dst, ",")
	if len(parts) != 5 || parts[2] == "" || parts[3] == "" {
		return nil, false
	}
	port, err := strconv.Atoi(parts[3])
	if err != nil || port < 0 || port > 65535 {
		return nil, false
	}
	if ip := net.ParseIP(parts[2]); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, true
	}
	return yunshuAddr{network: "udp", address: net.JoinHostPort(parts[2], parts[3])}, true
}

// yunshuMux multiplexes datagram flows over one long-lived Yunshu SSH channel.
type yunshuMux struct {
	openExtra string
	parseDst  bool

	mu      sync.Mutex
	sshConn ssh.Conn
	ch      ssh.Channel
	enc     *gob.Encoder

	nextID  atomic.Uint64
	flowsMu sync.RWMutex
	flows   map[string]*yunshuDatagramConn
}

func newYunshuMux(openExtra string, parseDst bool) *yunshuMux {
	return &yunshuMux{
		openExtra: openExtra,
		parseDst:  parseDst,
		flows:     make(map[string]*yunshuDatagramConn),
	}
}

func (m *yunshuMux) bind(conn ssh.Conn) {
	m.mu.Lock()
	m.sshConn, m.ch, m.enc = conn, nil, nil
	m.mu.Unlock()
}

func (m *yunshuMux) readLoop(ch ssh.Channel) {
	defer func() {
		_ = ch.Close()
		m.mu.Lock()
		if m.ch == ch {
			m.ch, m.enc = nil, nil
		}
		m.mu.Unlock()
	}()
	dec := gob.NewDecoder(ch)
	for {
		var pkt yunshuPacket
		if err := dec.Decode(&pkt); err != nil {
			return
		}
		var remoteAddr net.Addr
		if m.parseDst {
			var ok bool
			remoteAddr, ok = parseYunshuUDPDst(pkt.Dst)
			if !ok {
				continue
			}
		}
		m.flowsMu.RLock()
		flow := m.flows[pkt.Src]
		m.flowsMu.RUnlock()
		if flow == nil {
			continue
		}
		select {
		case flow.recv <- yunshuDatagram{addr: remoteAddr, payload: pkt.Payload}:
		default:
		}
	}
}

// openChannel opens the shared channel if connected and not already open.
// Caller holds m.mu.
func (m *yunshuMux) openChannel() error {
	if m.sshConn == nil || m.ch != nil {
		return nil
	}
	ch, reqs, err := m.sshConn.OpenChannel("tunnel", []byte(m.openExtra))
	if err != nil {
		return err
	}
	go ssh.DiscardRequests(reqs)
	m.ch, m.enc = ch, gob.NewEncoder(ch)
	go m.readLoop(ch)
	return nil
}

// send drops pkt while the tunnel is disconnected, as a datagram network would.
func (m *yunshuMux) send(pkt yunshuPacket) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.openChannel(); err != nil {
		return err
	}
	if m.ch == nil {
		return nil
	}
	if err := m.enc.Encode(pkt); err != nil {
		_ = m.ch.Close()
		m.ch, m.enc = nil, nil
		return err
	}
	return nil
}

func (m *yunshuMux) newFlow(network, pktType, dst, remote string) *yunshuDatagramConn {
	c := &yunshuDatagramConn{
		mux:            m,
		network:        network,
		pktType:        pktType,
		dst:            dst,
		remote:         remote,
		recv:           make(chan yunshuDatagram, yunshuFlowQueueSize),
		closed:         make(chan struct{}),
		readDeadlineCh: make(chan struct{}),
	}
	m.flowsMu.Lock()
	for {
		id := m.nextID.Add(1) - 1
		// Encode the flow ID as a valid 127.x.y.z:port (z in 1..254) so POPs
		// that parse Src as a UDPAddr accept it.
		port := 10000 + int(id%55535)
		ipNum := id / 55535
		d := byte(1 + ipNum%254)
		cOctet := byte((ipNum / 254) % 256)
		bOctet := byte((ipNum / (254 * 256)) % 256)
		addr := &net.UDPAddr{IP: net.IPv4(127, bOctet, cOctet, d), Port: port}
		src := addr.String()
		if _, exists := m.flows[src]; !exists {
			c.localUDP = addr
			c.src = src
			m.flows[src] = c
			break
		}
	}
	m.flowsMu.Unlock()
	return c
}

type yunshuDatagramConn struct {
	mux      *yunshuMux
	network  string
	pktType  string
	localUDP *net.UDPAddr
	src      string
	dst      string
	remote   string

	recv      chan yunshuDatagram
	closed    chan struct{}
	closeOnce sync.Once

	mu             sync.Mutex
	readDeadline   time.Time
	readDeadlineCh chan struct{}
}

func (c *yunshuDatagramConn) Read(b []byte) (int, error) {
	n, _, err := c.ReadFrom(b)
	return n, err
}

func (c *yunshuDatagramConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		dl := c.readDeadline
		dlCh := c.readDeadlineCh
		c.mu.Unlock()

		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerC = timer.C
		}

		select {
		case dg := <-c.recv:
			if timer != nil {
				timer.Stop()
			}
			return copy(b, dg.payload), dg.addr, nil
		case <-c.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-dlCh:
			if timer != nil {
				timer.Stop()
			}
		case <-timerC:
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

func (c *yunshuDatagramConn) Write(b []byte) (int, error) {
	return c.writeDst(b, c.dst)
}

func (c *yunshuDatagramConn) writeDst(b []byte, dst string) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}

	if err := c.mux.send(yunshuPacket{
		PktType: c.pktType,
		Src:     c.src,
		Dst:     dst,
		Payload: b,
	}); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *yunshuDatagramConn) Close() error {
	c.closeOnce.Do(func() {
		c.mux.flowsMu.Lock()
		delete(c.mux.flows, c.src)
		c.mux.flowsMu.Unlock()
		close(c.closed)
	})
	return nil
}

func (c *yunshuDatagramConn) LocalAddr() net.Addr {
	if c.network == "udp" {
		return c.localUDP
	}
	return yunshuAddr{c.network, c.src}
}
func (c *yunshuDatagramConn) RemoteAddr() net.Addr { return yunshuAddr{c.network, c.remote} }

func (c *yunshuDatagramConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

func (c *yunshuDatagramConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	close(c.readDeadlineCh)
	c.readDeadlineCh = make(chan struct{})
	c.mu.Unlock()
	return nil
}

// SetWriteDeadline is a no-op: writes never wait for a connection.
func (c *yunshuDatagramConn) SetWriteDeadline(time.Time) error { return nil }

type yunshuAddr struct {
	network string
	address string
}

func (a yunshuAddr) Network() string { return a.network }
func (a yunshuAddr) String() string  { return a.address }

type yunshuPacketConn struct {
	conn    *yunshuDatagramConn
	dialect *yunshuDialect
}

func (pc *yunshuPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	return pc.conn.ReadFrom(b)
}

func (pc *yunshuPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("nil destination address")
	}
	host, port, err := splitYunshuHostPort(addr.String())
	if err != nil {
		return 0, err
	}
	return pc.conn.writeDst(b, pc.dialect.udpPacketDst(host, port))
}

func (pc *yunshuPacketConn) Close() error                       { return pc.conn.Close() }
func (pc *yunshuPacketConn) LocalAddr() net.Addr                { return pc.conn.LocalAddr() }
func (pc *yunshuPacketConn) SetDeadline(t time.Time) error      { return pc.conn.SetDeadline(t) }
func (pc *yunshuPacketConn) SetReadDeadline(t time.Time) error  { return pc.conn.SetReadDeadline(t) }
func (pc *yunshuPacketConn) SetWriteDeadline(t time.Time) error { return pc.conn.SetWriteDeadline(t) }
