package acmedns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// dnsTimeout is for a whole TCP exchange, firstByte for its start: idle
	// connections must not hold the slots.
	dnsTimeout = 5 * time.Second
	firstByte  = time.Second
	// errorPause keeps a persistent socket error from spinning.
	errorPause = 50 * time.Millisecond
	// maxDNSConns bounds simultaneous TCP connections; further ones wait in
	// the kernel's queue.
	maxDNSConns = 16
	// maxDNSQuery is more than any query for one name needs.
	maxDNSQuery = 1232
)

// responder answers DNS queries for one name, the challenge record that is
// delegated to this server, and refuses everything else. It exists only while
// a certificate is being issued.
type responder struct {
	name  string // lower case, with the final dot
	value string
	udp   net.PacketConn
	tcp   net.Listener
}

func startResponder(ctx context.Context, listen, name, value string) (*responder, error) {
	var lc net.ListenConfig
	udp, err := lc.ListenPacket(ctx, "udp", listen)
	if err != nil {
		return nil, fmt.Errorf("DNS responder: %w", err)
	}
	// The same port, also when listen asks for a free one (tests).
	tcp, err := lc.Listen(ctx, "tcp", udp.LocalAddr().String())
	if err != nil {
		_ = udp.Close()
		return nil, fmt.Errorf("DNS responder: %w", err)
	}
	r := &responder{name: strings.ToLower(name), value: value, udp: udp, tcp: tcp}
	go r.serveUDP()
	go r.serveTCP()
	return r, nil
}

func (r *responder) close() {
	_ = r.udp.Close()
	_ = r.tcp.Close()
}

func (r *responder) serveUDP() {
	buf := make([]byte, maxDNSQuery)
	for {
		n, from, err := r.udp.ReadFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(errorPause)
			continue
		}
		if out := r.answer(buf[:n]); out != nil {
			_, _ = r.udp.WriteTo(out, from)
		}
	}
}

func (r *responder) serveTCP() {
	slots := make(chan struct{}, maxDNSConns)
	for {
		c, err := r.tcp.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(errorPause)
			continue
		}
		slots <- struct{}{}
		go func() {
			defer func() { _ = c.Close(); <-slots }()
			_ = c.SetDeadline(time.Now().Add(firstByte))
			var size [2]byte
			if _, err := io.ReadFull(c, size[:]); err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(dnsTimeout))
			n := binary.BigEndian.Uint16(size[:])
			if n > maxDNSQuery {
				return
			}
			q := make([]byte, n)
			if _, err := io.ReadFull(c, q); err != nil {
				return
			}
			if out := r.answer(q); out != nil {
				_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			}
		}()
	}
}

// answer returns the reply to a query, or nil when none should be sent.
func (r *responder) answer(query []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil || h.Response {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	head := dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired}
	ours := h.OpCode == 0 && q.Class == dnsmessage.ClassINET && strings.ToLower(q.Name.String()) == r.name
	if ours {
		head.Authoritative = true
	} else {
		head.RCode = dnsmessage.RCodeRefused
	}
	b := dnsmessage.NewBuilder(nil, head)
	b.EnableCompression()
	// The question is echoed as asked: resolvers check its letter case.
	if b.StartQuestions() != nil || b.Question(q) != nil {
		return nil
	}
	if ours {
		rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 1}
		if q.Type == dnsmessage.TypeTXT {
			err = errors.Join(b.StartAnswers(), b.TXTResource(rh, dnsmessage.TXTResource{TXT: []string{r.value}}))
		} else {
			err = errors.Join(b.StartAuthorities(), b.SOAResource(rh, dnsmessage.SOAResource{
				NS: q.Name, MBox: q.Name, Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: 1}))
		}
		if err != nil {
			return nil
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}
