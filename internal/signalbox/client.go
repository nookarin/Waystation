package signalbox

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// Packet is one relayed WireGuard packet and who sent it.
type Packet struct {
	Src     ID
	Payload []byte
}

// link is the transport under a Client.
type link interface {
	write(frame []byte) error
	read() ([]byte, error)
	close()
}

// Client is a device's connection to a Signal Box.
type Client struct {
	l      link
	cookie [CookieLen]byte
	id     ID

	rx   chan Packet
	done chan struct{}
	once sync.Once
	err  atomic.Value // error

	lastSeen atomic.Int64
	now      func() time.Time
}

const (
	pingEvery    = 15 * time.Second
	deadAfter    = 50 * time.Second
	helloRetries = 4
	helloWait    = 1500 * time.Millisecond
)

// ErrRejected is returned when the Signal Box refuses the device.
var ErrRejected = errors.New("signalbox: rejected")

// DialUDP connects over UDP. addr is host:port of the Station's relay port.
func DialUDP(ctx context.Context, addr string, sign ed25519.PrivateKey, wg [32]byte) (*Client, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	l := &udpLink{c: conn}
	cl, err := handshake(ctx, l, sign, wg, true)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return cl, nil
}

// DialWS connects over WebSocket. url is wss://host/path/control/v1/relay.
func DialWS(ctx context.Context, url string, hdr http.Header, sign ed25519.PrivateKey, wg [32]byte) (*Client, error) {
	c, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: hdr, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return nil, err
	}
	c.SetReadLimit(MaxPayload + 64)
	l := &wsLink{c: c}
	cl, err := handshake(ctx, l, sign, wg, false)
	if err != nil {
		l.close()
		return nil, err
	}
	return cl, nil
}

func handshake(ctx context.Context, l link, sign ed25519.PrivateKey, wg [32]byte, retry bool) (*Client, error) {
	tries := 1
	if retry {
		tries = helloRetries // UDP can lose the Hello or the reply
	}
	reply := make(chan []byte, 1)
	rerr := make(chan error, 1)
	go func() {
		for {
			b, err := l.read()
			if err != nil {
				rerr <- err
				return
			}
			if len(b) > 0 && (b[0] == TypeHelloOK || b[0] == TypeReject) {
				reply <- b
				return
			}
		}
	}()
	for i := 0; i < tries; i++ {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return nil, err
		}
		if err := l.write(EncodeHello(sign, wg, nonce, time.Now())); err != nil {
			return nil, err
		}
		select {
		case b := <-reply:
			if b[0] == TypeReject {
				why := byte(0)
				if len(b) > 1 {
					why = b[1]
				}
				return nil, fmt.Errorf("%w (reason %d)", ErrRejected, why)
			}
			cookie, id, err := DecodeHelloOK(b)
			if err != nil {
				return nil, err
			}
			c := &Client{l: l, cookie: cookie, id: id, rx: make(chan Packet, 512), done: make(chan struct{}), now: time.Now}
			c.lastSeen.Store(c.now().UnixNano())
			go c.readLoop()
			go c.pingLoop()
			return c, nil
		case err := <-rerr:
			return nil, err
		case <-time.After(helloWait):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, errors.New("signalbox: no reply to hello")
}

// ID is this device's relay id as the hub knows it.
func (c *Client) ID() ID { return c.id }

// Done is closed when the connection is gone.
func (c *Client) Done() <-chan struct{} { return c.done }

// Err says why the connection ended.
func (c *Client) Err() error {
	if e, ok := c.err.Load().(error); ok {
		return e
	}
	return nil
}

// Packets delivers relayed packets. It is never closed; watch Done.
func (c *Client) Packets() <-chan Packet { return c.rx }

// Send relays a WireGuard packet to another device.
func (c *Client) Send(dst ID, payload []byte) error {
	select {
	case <-c.done:
		return errors.New("signalbox: closed")
	default:
	}
	return c.l.write(EncodeSend(c.cookie, dst, payload))
}

// Close leaves the Signal Box.
func (c *Client) Close() { c.fail(errors.New("closed")) }

func (c *Client) fail(err error) {
	c.once.Do(func() {
		c.err.Store(err)
		close(c.done)
		c.l.close()
	})
}

func (c *Client) readLoop() {
	for {
		b, err := c.l.read()
		if err != nil {
			c.fail(err)
			return
		}
		c.lastSeen.Store(c.now().UnixNano())
		switch {
		case len(b) > 0 && b[0] == TypeRecv:
			src, payload, err := DecodeRecv(b)
			if err != nil {
				continue
			}
			select {
			case c.rx <- Packet{Src: src, Payload: payload}:
			default: // consumer is behind: drop
			}
		case len(b) > 0 && b[0] == TypeReject:
			c.fail(ErrRejected)
			return
		}
	}
}

// pingLoop keeps NAT mappings open and notices a path that went silent, so
// the caller can reconnect or switch transport.
func (c *Client) pingLoop() {
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
			if c.now().Sub(time.Unix(0, c.lastSeen.Load())) > deadAfter {
				c.fail(errors.New("signalbox: relay path is silent"))
				return
			}
			if err := c.l.write(EncodePing(c.cookie)); err != nil {
				c.fail(err)
				return
			}
		}
	}
}

// ---- links ----

type udpLink struct{ c net.Conn }

func (u *udpLink) write(f []byte) error { _, err := u.c.Write(f); return err }
func (u *udpLink) close()               { u.c.Close() }
func (u *udpLink) read() ([]byte, error) {
	buf := make([]byte, MaxPayload+64)
	n, err := u.c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

type wsLink struct{ c *websocket.Conn }

func (w *wsLink) write(f []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return w.c.Write(ctx, websocket.MessageBinary, f)
}
func (w *wsLink) close() { w.c.CloseNow() }
func (w *wsLink) read() ([]byte, error) {
	_, b, err := w.c.Read(context.Background())
	return b, err
}
