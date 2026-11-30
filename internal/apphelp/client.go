//go:build linux || darwin

package apphelp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/appapi"
)

// Client is the app's side (and `aba app grant`'s).
type Client struct {
	Socket string // "" is SocketPath()
	Ticket string
}

// ErrNoService: nothing answers on the socket (ABA isn't running).
var ErrNoService = errors.New("ABA's service isn't answering")

func (c *Client) socket() string {
	if c.Socket != "" {
		return c.Socket
	}
	return SocketPath()
}

// Call sends r and returns the answer, with the descriptor that came with
// it, if any (the caller closes it).
func (c *Client) Call(r Request) (Response, *os.File, error) {
	if r.Op != OpMint {
		r.Ticket = c.Ticket
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	nc, err := d.Dial("unix", c.socket())
	if err != nil {
		return Response{}, nil, errors.Join(ErrNoService, err)
	}
	conn := nc.(*net.UnixConn)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Minute))
	b, _ := json.Marshal(r)
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return Response{}, nil, err
	}
	conn.CloseWrite()
	body, f, err := readAll(conn, 64<<20)
	if err != nil {
		return Response{}, nil, err
	}
	var resp Response
	if err := json.Unmarshal(body, &resp); err != nil {
		if f != nil {
			f.Close()
		}
		return Response{}, nil, errors.New("ABA's service gave an odd answer")
	}
	return resp, f, nil
}

// Get asks for op and decodes its result into out (nil: dropped).
func (c *Client) Get(r Request, out any) error {
	resp, f, err := c.Call(r)
	if f != nil {
		f.Close()
	}
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(resp.Result, out)
}

// Raw asks for op and returns its result as it came (for the page).
func (c *Client) Raw(r Request) (json.RawMessage, error) {
	var m json.RawMessage
	if err := c.Get(r, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// Info is what this client may see.
func (c *Client) Info() (Info, error) {
	var in Info
	err := c.Get(Request{Op: OpInfo}, &in)
	return in, err
}

// Act asks the service to run an action and feeds line what the CLI
// prints, until it ends or ctx does. A request the service refused is an
// *appapi.RefusedError.
func (c *Client) Act(ctx context.Context, kind, id, arg string, line func(string)) error {
	resp, f, err := c.Call(Request{Op: OpAct, Kind: kind, ID: id, Arg: arg})
	if err != nil {
		if f != nil {
			f.Close()
		}
		return err
	}
	if !resp.OK {
		if f != nil {
			f.Close()
		}
		if resp.Refused {
			return &appapi.RefusedError{Msg: resp.Error}
		}
		return errors.New(resp.Error)
	}
	if !resp.Stream || f == nil {
		if f != nil {
			f.Close()
		}
		return errors.New("ABA's service sent no output")
	}
	defer f.Close()
	stop := context.AfterFunc(ctx, func() { f.SetReadDeadline(time.Now()) })
	defer stop()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	for sc.Scan() {
		line(sc.Text())
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return sc.Err()
}

// Reveal is phone-reveal: the ntfy topic, for the app's own window.
func (c *Client) Reveal() (Reveal, error) {
	var r Reveal
	err := c.Get(Request{Op: OpAct, Kind: appapi.ActPhoneReveal}, &r)
	return r, err
}

// pollable makes a received descriptor one whose reads can be stopped (a
// deadline), as readAll's file is.
func pollable(fd int) { unix.SetNonblock(fd, true) }
