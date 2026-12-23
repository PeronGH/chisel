package chclient

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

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
)

var yunshuTunnelRemotes = settings.Remotes{
	{LocalProto: "tcp", LocalHost: "127.0.0.1", LocalPort: "40000"},
	{LocalProto: "udp", LocalHost: "127.0.0.1", LocalPort: "40001"},
	{LocalProto: "icmp", LocalHost: "127.0.0.1", LocalPort: "40002"},
}

// YunshuConfig enables EagleCloud's Chisel-derived wire protocol on a Client.
// Unset fields fall back to the wire values observed from the Linux client.
type YunshuConfig struct {
	// Token is the raw control-plane JWT sent in the __Host-brizoo-token cookie.
	Token string
	// Line selects the tunnel line ("ia" or "pa"). Defaults to "ia".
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
	return &yunshuDialect{
		token:           token,
		line:            line,
		protocolVersion: protocolVersion,
		configVersion:   configVersion,
		clientVersion:   clientVersion,
		userAttr:        append([]byte(nil), userAttr...),
		extraInfo:       append([]byte(nil), extraInfo...),
		sourceB64:       base64.StdEncoding.EncodeToString([]byte(source)),
	}, nil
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

func (y *yunshuDialect) openTCPChannel(sshConn ssh.Conn, address string) (ssh.Channel, <-chan *ssh.Request, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, nil, err
	}
	extra := fmt.Sprintf("%s,tcp,%s,%s,%s", y.line, host, port, y.sourceB64)
	return sshConn.OpenChannel("tunnel", []byte(extra))
}
