package relay

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fosrl/gerbil/internal/metrics"
	"github.com/fosrl/gerbil/logger"
)

// The TCP relay carries the packets a site or client would normally send over
// UDP, for networks that block UDP. Each packet is a frame: a 2 byte big endian
// length and that many bytes. An empty frame is a ping and is answered with one.
// See docs/tcp-relay.md. The other end is newt's tcprelay package.

const (
	// tcpMaxPacket is the largest packet a frame may hold. It matches the
	// buffers of the UDP relay.
	tcpMaxPacket = 1500
	// tcpIdleTimeout closes a connection that sent nothing for this long. The
	// other end pings well within it.
	tcpIdleTimeout = 3 * time.Minute
	// tcpWriteTimeout closes a connection that takes no data for this long.
	tcpWriteTimeout = 15 * time.Second
	// tcpQueueSize is how many packets wait for a slow connection before new
	// ones are dropped, as a full UDP buffer would. The traffic inside the
	// tunnel then slows down by itself.
	tcpQueueSize = 128
	// tcpMaxUnsent is how many bytes the kernel may hold back besides that.
	// Together they are about 50ms at 40 Mbit/s. More only adds delay.
	tcpMaxUnsent = 64 * 1024
)

// tcpClientPrefix starts the addresses made up for TCP clients: an IPv6 unique
// local prefix followed by 10 random bytes. They go wherever a UDP client's
// address does, including to Pangolin as the client's endpoint. The client's
// real address would not do: behind a NAT, another client's UDP socket can have
// the same IP and port. Nothing can be sent to these addresses, so Pangolin
// offering one to a peer as a direct endpoint only means that attempt fails.
var tcpClientPrefix = []byte{0xfd, 0x70, 0x67, 0x74, 0x63, 0x70}

func newTCPClientAddr() (*net.UDPAddr, error) {
	ip := make(net.IP, net.IPv6len)
	n := copy(ip, tcpClientPrefix)
	if _, err := rand.Read(ip[n:]); err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: ip, Port: 1}, nil
}

func isTCPClientAddr(addr *net.UDPAddr) bool {
	return len(addr.IP) == net.IPv6len && string(addr.IP[:len(tcpClientPrefix)]) == string(tcpClientPrefix)
}

var errTCPClientGone = errors.New("TCP relay client disconnected")

// tcpClient is one TCP relay connection.
type tcpClient struct {
	conn      net.Conn
	queue     chan []byte // whole frames
	done      chan struct{}
	closeOnce sync.Once
}

func newTCPClient(conn net.Conn) *tcpClient {
	if sc := underlyingConn(conn); sc != nil {
		limitUnsent(sc, tcpMaxUnsent)
	}
	c := &tcpClient{
		conn:  conn,
		queue: make(chan []byte, tcpQueueSize),
		done:  make(chan struct{}),
	}
	go c.writeLoop()
	return c
}

// underlyingConn returns the socket below TLS and other wrappers, or nil.
func underlyingConn(conn net.Conn) syscall.Conn {
	for {
		if sc, ok := conn.(syscall.Conn); ok {
			return sc
		}
		wrapper, ok := conn.(interface{ NetConn() net.Conn })
		if !ok {
			return nil
		}
		conn = wrapper.NetConn()
	}
}

func (c *tcpClient) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

// send queues a copy of packet. It never blocks: if the connection can't keep
// up the packet is dropped.
func (c *tcpClient) send(packet []byte) {
	if len(packet) > tcpMaxPacket {
		return
	}
	frame := make([]byte, 2+len(packet))
	binary.BigEndian.PutUint16(frame, uint16(len(packet)))
	copy(frame[2:], packet)
	select {
	case c.queue <- frame:
	default:
		metrics.RecordProxyConnectionError(relayIfname, "tcp_queue_full")
	}
}

// writeLoop writes queued frames, as many at a time as are waiting.
func (c *tcpClient) writeLoop() {
	defer c.close()
	w := bufio.NewWriterSize(c.conn, 16*1024)
	for {
		var frame []byte
		select {
		case frame = <-c.queue:
		case <-c.done:
			return
		}
		_ = c.conn.SetWriteDeadline(time.Now().Add(tcpWriteTimeout))
		for frame != nil {
			if _, err := w.Write(frame); err != nil {
				return
			}
			select {
			case frame = <-c.queue:
			default:
				frame = nil
			}
		}
		if err := w.Flush(); err != nil {
			return
		}
	}
}

// readLoop calls handle with each packet until the connection ends. handle must
// not keep the packet.
func (c *tcpClient) readLoop(r io.Reader, handle func(packet []byte)) error {
	defer c.close()
	br := bufio.NewReaderSize(r, 16*1024)
	buf := make([]byte, tcpMaxPacket)
	var header [2]byte
	for {
		if err := c.conn.SetReadDeadline(time.Now().Add(tcpIdleTimeout)); err != nil {
			return err
		}
		if _, err := io.ReadFull(br, header[:]); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(header[:]))
		if n > tcpMaxPacket {
			return fmt.Errorf("frame of %d bytes is too large", n)
		}
		if _, err := io.ReadFull(br, buf[:n]); err != nil {
			return err
		}
		if n == 0 {
			c.send(nil)
			continue
		}
		handle(buf[:n])
	}
}

// ServeTCPClient relays for a client connected over TCP until it disconnects.
// Its packets are handled like ones that arrived on the UDP port. r is what to
// read from, in case some of conn has been read already.
func (s *UDPProxyServer) ServeTCPClient(conn net.Conn, r io.Reader) {
	defer conn.Close()
	addr, err := newTCPClientAddr()
	if err != nil {
		logger.Error("Failed to make an address for a TCP relay client: %v", err)
		return
	}
	key := addr.String()
	client := newTCPClient(conn)
	s.tcpClients.Store(key, client)
	stop := context.AfterFunc(s.ctx, client.close)
	logger.Debug("TCP relay client %s connected from %s", key, conn.RemoteAddr())

	err = client.readLoop(r, func(packet []byte) {
		s.processPacket(Packet{data: packet, remoteAddr: addr, n: len(packet)})
	})

	stop()
	s.tcpClients.Delete(key)
	s.forgetClient(key)
	logger.Debug("TCP relay client %s disconnected: %v", key, err)
}

// clientWriter returns the function that sends a packet to the client at addr.
func (s *UDPProxyServer) clientWriter(addr *net.UDPAddr) func([]byte) error {
	if !isTCPClientAddr(addr) {
		return func(packet []byte) error {
			_, err := s.conn.WriteToUDP(packet, addr)
			return err
		}
	}
	value, ok := s.tcpClients.Load(addr.String())
	if !ok {
		return func([]byte) error { return errTCPClientGone }
	}
	client := value.(*tcpClient)
	return func(packet []byte) error {
		client.send(packet)
		return nil
	}
}

// forgetClient drops the mapping and sockets of a client whose address won't be
// used again, rather than leaving them to the idle cleanup.
func (s *UDPProxyServer) forgetClient(clientAddr string) {
	if _, ok := s.proxyMappings.LoadAndDelete(clientAddr); ok {
		metrics.RecordProxyMapping(relayIfname, -1)
	}
	s.connections.Range(func(key, value interface{}) bool {
		// Keys are "destAddr-clientAddr"
		if strings.HasSuffix(key.(string), "-"+clientAddr) {
			if _, ok := s.connections.LoadAndDelete(key); ok {
				_ = value.(*DestinationConn).conn.Close()
				s.connectionCount.Add(-1)
				metrics.RecordUDPConnection(relayIfname, -1)
			}
		}
		return true
	})
}

// ServeTCPWireGuard passes packets between a TCP connection and the WireGuard
// interface listening on wgPort of this host, until the connection ends or ctx
// is done. Sites use it for their tunnel to this node. WireGuard sees a
// loopback peer endpoint, with its own port for each connection.
func ServeTCPWireGuard(ctx context.Context, conn net.Conn, r io.Reader, wgPort int) {
	defer conn.Close()
	wg, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: wgPort})
	if err != nil {
		logger.Error("Failed to open a socket to WireGuard for a TCP connection: %v", err)
		return
	}
	defer wg.Close()

	client := newTCPClient(conn)
	stop := context.AfterFunc(ctx, client.close)
	defer stop()

	go func() {
		defer client.close()
		buf := make([]byte, tcpMaxPacket)
		for {
			n, err := wg.Read(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				// Refused while the interface is down or being recreated
				select {
				case <-client.done:
					return
				case <-time.After(100 * time.Millisecond):
				}
				continue
			}
			client.send(buf[:n])
		}
	}()

	err = client.readLoop(r, func(packet []byte) {
		_, _ = wg.Write(packet)
	})
	logger.Debug("TCP WireGuard connection from %s ended: %v", conn.RemoteAddr(), err)
}
