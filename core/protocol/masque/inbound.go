package masque

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/wireguard"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

var (
	localPrefix        = netip.MustParsePrefix("10.192.0.1/32")
	sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")
)

type Inbound struct {
	inbound.Adapter
	ctx       context.Context
	router    adapter.Router
	logger    log.ContextLogger
	options   Options
	tls       tls.ServerConfig
	listener  *listener.Listener
	tunnel    wireguard.Device
	mu        sync.RWMutex
	users     map[string]User
	sessions  map[netip.Addr]*session
	nextIP    uint32
	deviceKey []byte
}

type session struct {
	user   User
	tunnel packetStream
}

type packetStream interface {
	ReadPacket([]byte) (int, error)
	WritePacket([]byte) ([]byte, error)
	Close() error
}

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register(registry, Type, NewInbound)
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Inbound, error) {
	if options.ListenPort == 0 || options.TLS == nil || !options.TLS.Enabled {
		return nil, errors.New("MASQUE requires a listen port and TLS")
	}
	if options.HTTPVersion != 2 {
		return nil, errors.New("MASQUE requires HTTP/2 over TCP")
	}
	if !h2Available() {
		return nil, errors.New("this build does not enable HTTP/2 Extended CONNECT")
	}
	tlsConfig, err := tls.NewServer(ctx, logger, *options.TLS)
	if err != nil {
		return nil, err
	}
	tlsConfig.SetNextProtos([]string{"h2"})
	h := &Inbound{
		Adapter: inbound.NewAdapter(Type, tag), ctx: ctx, router: router, logger: logger,
		options: options, tls: tlsConfig, sessions: make(map[netip.Addr]*session), nextIP: 2,
	}
	h.UpdateUsers(options.Users)
	h.listener = listener.New(listener.Options{Context: ctx, Logger: logger, Listen: options.ListenOptions})
	return h, nil
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if err := h.tls.Start(); err != nil {
		return err
	}
	scope.Add(h.tls.Close)
	tlsConfig, err := h.tls.STDConfig()
	if err != nil {
		return err
	}
	tlsConfig = tlsConfig.Clone()
	h.enableDevices(tlsConfig)
	network := service.FromContext[adapter.NetworkManager](h.ctx)
	h.tunnel, err = wireguard.NewDevice(wireguard.DeviceOptions{
		Context: h.ctx, Logger: h.logger, Handler: h, MTU: MTU,
		Address: []netip.Prefix{localPrefix}, UDPTimeout: C.UDPTimeout, ICMPTimeout: C.ICMPTimeout,
		InterfaceFinder: network.InterfaceFinder(),
	})
	if err != nil {
		return err
	}
	scope.Add(h.tunnel.Close)
	if err = h.tunnel.Start(); err != nil {
		return err
	}
	return h.startH2(scope, tlsConfig)
}

func (h *Inbound) UpdateUsers(users []User) {
	updated := make(map[string]User, len(users))
	for _, user := range users {
		if user.ID != 0 && user.Name != "" && user.Password != "" {
			updated[user.Username()] = user
		}
	}
	h.mu.Lock()
	h.users = updated
	var closed []packetStream
	for address, s := range h.sessions {
		if user, ok := updated[s.user.Username()]; !ok || user != s.user {
			delete(h.sessions, address)
			if s.tunnel != nil {
				closed = append(closed, s.tunnel)
			}
		}
	}
	h.mu.Unlock()
	for _, conn := range closed {
		conn.Close()
	}
}

func (h *Inbound) CloseUserSessions(keep map[string]struct{}) int {
	return h.closeSessions(func(user string) bool {
		_, allowed := keep[user]
		return !allowed
	})
}

func (h *Inbound) KickUserSessions(name string) int {
	return h.closeSessions(func(user string) bool { return user == name })
}

func (h *Inbound) closeSessions(match func(string) bool) int {
	h.mu.Lock()
	var closed []packetStream
	for address, s := range h.sessions {
		if match(s.user.Name) {
			delete(h.sessions, address)
			if s.tunnel != nil {
				closed = append(closed, s.tunnel)
			}
		}
	}
	h.mu.Unlock()
	for _, conn := range closed {
		conn.Close()
	}
	return len(closed)
}

func (h *Inbound) reserveSession(username, password string) (netip.Addr, *session, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	user, ok := h.users[username]
	if !ok || subtle.ConstantTimeCompare([]byte(user.Password), []byte(password)) != 1 {
		return netip.Addr{}, nil, http.StatusProxyAuthRequired
	}
	if h.nextIP&255 >= 255 {
		h.nextIP += 3
	} // reserve network, gateway and broadcast in each /24
	// Never recycle an address while old stack flows may still carry it.
	if h.nextIP >= (1<<22)-1 || len(h.sessions) >= 4096 {
		return netip.Addr{}, nil, http.StatusServiceUnavailable
	}
	var ip [4]byte
	binary.BigEndian.PutUint32(ip[:], 0x0ac00000+h.nextIP)
	h.nextIP++
	address := netip.AddrFrom4(ip)
	s := &session{user: user}
	h.sessions[address] = s
	return address, s, http.StatusOK
}

func (h *Inbound) serveConnectIP(w http.ResponseWriter, r *http.Request) {
	device := r.URL.Path == "/vpn"
	if !device && r.URL.Path != Path {
		http.NotFound(w, r)
		return
	}
	connect := r.Method == http.MethodConnect && r.Header.Get(":protocol") == "connect-ip"
	cli := !device && r.Method == http.MethodPost && r.Header.Get("Content-Type") == "application/vnd.sui.ip-capsules"
	if r.ProtoMajor != 2 || !(connect || cli) || r.Header.Get("Capsule-Protocol") != "?1" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	authRequest := &http.Request{Header: http.Header{"Authorization": r.Header.Values("Proxy-Authorization")}}
	username, password, ok := authRequest.BasicAuth()
	if device {
		username, password, ok = h.deviceLogin(r.TLS)
	}
	if !ok {
		username = ""
	}
	address, session, status := h.reserveSession(username, password)
	if status != http.StatusOK {
		if status == http.StatusProxyAuthRequired {
			w.Header().Set("Proxy-Authenticate", `Basic realm="S-UI MASQUE"`)
		}
		w.WriteHeader(status)
		return
	}
	defer func() {
		h.mu.Lock()
		delete(h.sessions, address)
		h.mu.Unlock()
	}()
	if device {
		if socket, ok := r.Context().Value(h2SocketKey{}).(net.Conn); ok {
			tuneDeviceTCP(socket)
		}
	}
	h.serveH2(w, r, address, session)
}

func (h *Inbound) attachSession(address netip.Addr, session *session, conn packetStream) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions[address] != session {
		return false
	}
	session.tunnel = conn
	return true
}

func (h *Inbound) readPackets(ctx context.Context, address netip.Addr, session *session, conn packetStream) {
	h.logger.InfoContext(ctx, "[", session.user.Name, "] MASQUE tunnel assigned ", address)
	var packet [1501]byte
	packets := make([][]byte, 1)
	for {
		n, err := conn.ReadPacket(packet[:])
		if err != nil {
			return
		}
		if n <= 1500 && gatewayEcho(packet[:n], address) {
			if _, err := conn.WritePacket(packet[:n]); err != nil {
				return
			}
			continue
		}
		src, dst, ok := ipv4Addresses(packet[:n])
		if n <= 1500 && ok && src == address && allowedDestination(dst) {
			packets[0] = packet[:n]
			if _, err := h.tunnel.Write(packets, 0); err != nil {
				return
			}
		}
	}
}

func ipv4Addresses(packet []byte) (src, dst netip.Addr, ok bool) {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return src, dst, false
	}
	return netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20])), true
}

func allowedDestination(address netip.Addr) bool {
	return address.IsGlobalUnicast() && !address.IsPrivate() &&
		!sharedAddressSpace.Contains(address) && address != netip.AddrFrom4([4]byte{168, 63, 129, 16})
}

func (h *Inbound) sendPackets() {
	// Keep one extra byte so oversized reads are rejected, never forwarded truncated.
	var packet [MTU + 1]byte
	sizes := []int{0}
	packets := [][]byte{packet[:]}
	for {
		_, err := h.tunnel.Read(packets, sizes, 0)
		if err != nil {
			return
		}
		_, dest, ok := ipv4Addresses(packet[:sizes[0]])
		if !ok {
			continue
		}
		h.mu.RLock()
		var conn packetStream
		if session := h.sessions[dest]; session != nil {
			conn = session.tunnel
		}
		h.mu.RUnlock()
		if conn != nil {
			conn.WritePacket(packet[:sizes[0]])
		}
	}
}

func (h *Inbound) metadata(source, destination M.Socksaddr) adapter.InboundContext {
	h.mu.RLock()
	defer h.mu.RUnlock()
	metadata := adapter.InboundContext{Inbound: h.Tag(), InboundType: Type, Source: source, Destination: destination}
	if session := h.sessions[source.Addr]; session != nil && session.tunnel != nil && allowedDestination(destination.Addr) {
		metadata.User = session.user.Name
	}
	return metadata
}

func (h *Inbound) JudgeFlow(network uint8, source, destination netip.AddrPort, _ []byte) tun.FlowVerdict {
	if h.metadata(M.SocksaddrFromNetIP(source), M.SocksaddrFromNetIP(destination)).User == "" {
		return tun.FlowVerdict{Action: tun.ActionReject}
	}
	switch network {
	case uint8(header.TCPProtocolNumber), uint8(header.UDPProtocolNumber):
		// Defer routing to the regular connection handlers, which pass
		// the authenticated user to the router and traffic tracker.
		return tun.FlowVerdict{Action: tun.ActionAccept}
	default:
		return tun.FlowVerdict{Action: tun.ActionReject}
	}
}

func (h *Inbound) NewDNSPacket(payload []byte, source, destination M.Socksaddr, writer N.PacketWriter) {
	metadata := h.metadata(source, destination)
	if metadata.User != "" {
		metadata.Network = N.NetworkUDP
		metadata.Protocol = C.ProtocolDNS
		h.router.HijackDNSPacket(log.ContextWithNewID(h.ctx), payload, writer, metadata)
	}
}

func (h *Inbound) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	metadata := h.metadata(source, destination)
	if metadata.User == "" {
		N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	h.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (h *Inbound) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	metadata := h.metadata(source, destination)
	if metadata.User == "" {
		N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	h.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}
