package control

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
)

// Client is a watcher's connection to a session.
type Client struct {
	conn net.Conn
	sc   *bufio.Scanner

	wmu sync.Mutex
	enc *json.Encoder
}

// Dial connects to a session's control socket and authenticates.
func Dial(path, token string) (*Client, error) {
	short, release, err := socketPath(path)
	if err != nil {
		return nil, err
	}
	defer release()
	conn, err := net.DialTimeout("unix", short, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	c := &Client{conn: conn, sc: bufio.NewScanner(conn), enc: json.NewEncoder(conn)}
	c.sc.Buffer(make([]byte, 0, 64*1024), MaxMessage)
	// A server that has already rejected this connection closes it, so the
	// write can fail; Next then reports the closed connection.
	if err := c.write(Message{Type: TypeAuth, Token: token}); err != nil &&
		!errors.Is(err, syscall.EPIPE) && !errors.Is(err, syscall.ECONNRESET) {
		conn.Close()
		return nil, err
	}
	return c, nil
}

func (c *Client) write(m Message) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := c.enc.Encode(m); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	return nil
}

// Next blocks for the next message from the session. When the connection
// ends it returns an error for which IsClosed is true: the session ended, or
// it rejected this client (wrong token, or the client is inside the sandbox).
func (c *Client) Next() (Message, error) {
	if !c.sc.Scan() {
		if err := c.sc.Err(); err != nil && !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, net.ErrClosed) {
			return Message{}, fmt.Errorf("control: %w", err)
		}
		return Message{}, errClosed
	}
	var m Message
	if err := json.Unmarshal(c.sc.Bytes(), &m); err != nil {
		return Message{}, fmt.Errorf("control: bad message: %w", err)
	}
	return m, nil
}

type closedError struct{}

func (closedError) Error() string { return "control: connection closed" }

var errClosed error = closedError{}

// IsClosed reports whether err means the connection ended normally.
func IsClosed(err error) bool { return err == errClosed }

// Answer replies to a request.
func (c *Client) Answer(id uint64, allow bool, scope approve.Scope) error {
	return c.write(Message{Type: TypeAnswer, ID: id, Allow: allow, Scope: scope})
}

// Close disconnects.
func (c *Client) Close() error { return c.conn.Close() }
