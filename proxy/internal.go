package proxy

import (
	"io"
	"net"
	"sync"
)

// InternalListener is a net.Listener fed by the SNI proxy instead of a
// socket. Connections whose SNI matches the name it was registered under
// (SetInternalRoute) are handed to it with their ClientHello still unread,
// so a tls.Server or http.Server on top of it sees an ordinary TLS
// connection. It lets a service share the public SNI port with no extra
// port opened and no extra dial.
type InternalListener struct {
	conns     chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
	addr      net.Addr
}

// NewInternalListener returns an InternalListener reporting addr as its
// address.
func NewInternalListener(addr net.Addr) *InternalListener {
	return &InternalListener{
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
		addr:   addr,
	}
}

func (l *InternalListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *InternalListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *InternalListener) Addr() net.Addr { return l.addr }

// deliver hands c to Accept. It returns false if the listener is closed.
func (l *InternalListener) deliver(c net.Conn) bool {
	select {
	case l.conns <- c:
		return true
	case <-l.closed:
		return false
	}
}

// handoffConn replays the bytes the SNI proxy peeked (via reader) before
// reading the rest of the connection, and signals done once whoever accepted
// it closes it, so handleConnection can hold its connection slot until then.
type handoffConn struct {
	net.Conn
	reader    io.Reader
	done      chan struct{}
	closeOnce sync.Once
}

func newHandoffConn(conn net.Conn, reader io.Reader) *handoffConn {
	return &handoffConn{Conn: conn, reader: reader, done: make(chan struct{})}
}

func (c *handoffConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

// NetConn returns the client's connection, like tls.Conn's method. Reading from it
// directly would miss what was peeked.
func (c *handoffConn) NetConn() net.Conn { return c.Conn }

func (c *handoffConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() { close(c.done) })
	return err
}
