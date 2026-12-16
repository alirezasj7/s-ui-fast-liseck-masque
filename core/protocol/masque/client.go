package masque

import (
	"bufio"
	"context"
	stdtls "crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/wireguard"
	J "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/http2"
)

const ClientType = "masque-client"

type Client struct {
	outbound.Adapter
	ctx      context.Context
	logger   log.ContextLogger
	profile  Profile
	tunnel   wireguard.Device
	resolver *net.Resolver
}

func RegisterClient(registry *outbound.Registry) {
	outbound.Register(registry, ClientType, NewClient)
}

func NewClient(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, profile Profile) (adapter.Outbound, error) {
	if profile.HTTPVersion != 2 {
		return nil, errors.New("MASQUE requires HTTP/2 over TCP")
	}
	if profile.Server == "" || profile.ServerPort == 0 || profile.Username == "" ||
		profile.Password == "" || profile.Path != Path || (profile.MTU != MTU && profile.MTU != 1200) {
		return nil, errors.New("invalid MASQUE profile")
	}
	return &Client{
		Adapter: outbound.NewAdapter(ClientType, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		ctx:     ctx, logger: logger, profile: profile,
	}, nil
}

func (c *Client) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	configuration, err := json.Marshal(c.profile.TLS)
	if err != nil {
		return err
	}
	var tlsOptions option.OutboundTLSOptions
	if err := J.Unmarshal(configuration, &tlsOptions); err != nil {
		return err
	}
	if !tlsOptions.Enabled || tlsOptions.Insecure {
		return errors.New("MASQUE requires TLS certificate verification")
	}
	tlsConfig, err := tls.NewClient(c.ctx, c.logger, c.profile.Server, tlsOptions)
	if err != nil {
		return err
	}
	standardTLS, err := tlsConfig.STDConfig()
	if err != nil {
		return err
	}
	standardTLS = standardTLS.Clone()
	standardTLS.NextProtos = []string{"h2"}
	standardTLS.MinVersion = stdtls.VersionTLS13

	ctx, cancel := context.WithTimeout(c.ctx, 15*time.Second)
	defer cancel()
	server := net.JoinHostPort(c.profile.Server, strconv.Itoa(int(c.profile.ServerPort)))
	tunnel, local, err := dialH2(ctx, c.ctx, standardTLS, server, c.profile)
	if err != nil {
		return err
	}
	scope.Add(tunnel.Close)
	c.tunnel, err = wireguard.NewDevice(wireguard.DeviceOptions{
		Context: c.ctx, Logger: c.logger, MTU: uint32(c.profile.MTU), Address: []netip.Prefix{local},
	})
	if err != nil {
		return err
	}
	scope.Add(c.tunnel.Close)
	if err := c.tunnel.Start(); err != nil {
		return err
	}
	c.resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return c.tunnel.DialContext(ctx, network, M.ParseSocksaddr("1.1.1.1:53"))
	}}
	go c.copyServerPackets(tunnel)
	go c.copyClientPackets(tunnel)
	return nil
}

func (c *Client) copyServerPackets(tunnel *clientH2) {
	defer c.tunnel.Close()
	var packet [MTU + 1]byte
	packets := make([][]byte, 1)
	for {
		n, err := tunnel.ReadPacket(packet[:])
		if err != nil {
			return
		}
		if n <= MTU {
			packets[0] = packet[:n]
			if _, err := c.tunnel.Write(packets, 0); err != nil {
				return
			}
		}
	}
}

func (c *Client) copyClientPackets(tunnel *clientH2) {
	defer tunnel.Close()
	var packet [65535]byte
	sizes := []int{0}
	packets := [][]byte{packet[:]}
	for {
		if _, err := c.tunnel.Read(packets, sizes, 0); err != nil {
			return
		}
		if _, err := tunnel.WritePacket(packet[:sizes[0]]); err != nil {
			return
		}
	}
}

func (c *Client) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.IsFqdn() {
		return c.tunnel.DialContext(ctx, network, destination)
	}
	addresses, err := c.resolver.LookupNetIP(ctx, "ip4", destination.Fqdn)
	if err != nil {
		return nil, err
	}
	return N.DialSerial(ctx, c.tunnel, network, destination, addresses)
}

func (c *Client) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, _, err := c.ListenPacketWithDestination(ctx, destination)
	return conn, err
}

func (c *Client) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	if !destination.IsFqdn() {
		conn, err := c.tunnel.ListenPacket(ctx, destination)
		return conn, destination.Addr, err
	}
	addresses, err := c.resolver.LookupNetIP(ctx, "ip4", destination.Fqdn)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return N.ListenSerial(ctx, c.tunnel, destination, addresses)
}

// The client and server share the CONNECT-IP capsule reader. The request
// body carries outgoing IP packets and the response body carries replies.
type clientH2 struct {
	*h2Stream
	upload    *io.PipeWriter
	conn      net.Conn
	closeOnce sync.Once
}

func (c *clientH2) Close() error {
	c.closeOnce.Do(func() {
		c.upload.Close()
		c.conn.Close()
		c.body.Close()
	})
	return nil
}

func (c *clientH2) WritePacket(packet []byte) ([]byte, error) {
	_, err := c.upload.Write(makeCapsule(capsuleDatagram, append([]byte{0}, packet...)))
	return nil, err
}

func dialH2(ctx, lifetime context.Context, config *stdtls.Config, server string, profile Profile) (*clientH2, netip.Prefix, error) {
	var zero netip.Prefix
	conn, err := (&stdtls.Dialer{Config: config}).DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, zero, err
	}
	reader, writer := io.Pipe()
	success := false
	defer func() {
		if !success {
			writer.Close()
			reader.Close()
			conn.Close()
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	client, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		return nil, zero, err
	}
	req, err := http.NewRequestWithContext(lifetime, http.MethodPost, "https://"+server+profile.Path, reader)
	if err != nil {
		return nil, zero, err
	}
	req.ContentLength = -1
	// Go 1.27 ClientConn rejects pseudo-headers. Use the panel CLI capsule transport.
	req.Header.Set("Content-Type", "application/vnd.sui.ip-capsules")
	req.Header.Set("Capsule-Protocol", "?1")
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(profile.Username+":"+profile.Password)))
	res, err := client.RoundTrip(req)
	if err != nil {
		return nil, zero, err
	}
	if res.StatusCode != http.StatusOK || res.Header.Get("Capsule-Protocol") != "?1" {
		res.Body.Close()
		return nil, zero, fmt.Errorf("MASQUE CONNECT-IP rejected: %s", res.Status)
	}
	input := bufio.NewReaderSize(res.Body, 16<<10)
	addr, err := readAssignment(input)
	if err != nil {
		res.Body.Close()
		return nil, zero, err
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		res.Body.Close()
		return nil, zero, err
	}
	success = true
	return &clientH2{h2Stream: &h2Stream{body: res.Body, input: input}, conn: conn, upload: writer}, addr, nil
}

// The panel sends one IPv4 /32 assignment followed by the default route.
func readAssignment(r *bufio.Reader) (netip.Prefix, error) {
	var zero netip.Prefix
	typ, err := quicvarint.Read(r)
	if err != nil {
		return zero, err
	}
	size, err := quicvarint.Read(r)
	if err != nil {
		return zero, err
	}
	if typ != capsuleAssign || size != 7 {
		return zero, errors.New("expected MASQUE IPv4 address assignment")
	}
	var b [7]byte
	if _, err = io.ReadFull(r, b[:]); err != nil {
		return zero, err
	}
	if b[0] != 0 || b[1] != 4 || b[6] != 32 {
		return zero, errors.New("invalid MASQUE IPv4 prefix")
	}
	return netip.PrefixFrom(netip.AddrFrom4([4]byte(b[2:6])), 32), nil
}
