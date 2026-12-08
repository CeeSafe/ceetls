// Go crypto/tls's half of the TLS 1.3 benchmark (tools/bench.py): the same scenarios as tools/bench/ceetls.
//
//	bench_go <certificates directory> <scenario> <seconds>
//
// crypto/tls runs a connection over a net.Conn, so each side runs in its own goroutine over an in-memory pipe, with
// GOMAXPROCS=1. A side's time runs from when its Read returns with records until its next Read waits for more: the
// time it spent on the records, its replies included, and not the other side's. Go chooses TLS 1.3's suite itself
// (AES-128-GCM where the CPU has AES), so bulk-aes256 and bulk-chacha are not run.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"time"
)

const chunk = 16384

func die(what string, err error) {
	fmt.Fprintf(os.Stderr, "bench_go: %s: %v\n", what, err)
	os.Exit(2)
}

// pipe is one direction's bytes; a reader waits until there are some.
type pipe struct {
	mu   sync.Mutex
	cond *sync.Cond
	buf  bytes.Buffer
	shut bool
}

func newPipe() *pipe {
	p := &pipe{}
	p.cond = sync.NewCond(&p.mu)
	return p
}

// end is one side's net.Conn, timing that side's work between its waits.
type end struct {
	in, out *pipe
	busy    time.Duration
	resumed time.Time
	running bool
}

func (e *end) start() { e.resumed, e.running = time.Now(), true }
func (e *end) stop() {
	if e.running {
		e.busy += time.Since(e.resumed)
		e.running = false
	}
}

func (e *end) Read(b []byte) (int, error) {
	e.in.mu.Lock()
	if e.in.buf.Len() == 0 {
		e.stop()
		for e.in.buf.Len() == 0 && !e.in.shut {
			e.in.cond.Wait()
		}
		e.start()
	}
	defer e.in.mu.Unlock()
	if e.in.buf.Len() == 0 {
		return 0, io.EOF
	}
	return e.in.buf.Read(b)
}

func (e *end) Write(b []byte) (int, error) {
	e.out.mu.Lock()
	defer e.out.mu.Unlock()
	n, _ := e.out.buf.Write(b)
	e.out.cond.Signal()
	return n, nil
}

func (e *end) Close() error {
	e.out.mu.Lock()
	e.out.shut = true
	e.out.cond.Signal()
	e.out.mu.Unlock()
	return nil
}

func (e *end) LocalAddr() net.Addr                { return &net.UnixAddr{} }
func (e *end) RemoteAddr() net.Addr               { return &net.UnixAddr{} }
func (e *end) SetDeadline(t time.Time) error      { return nil }
func (e *end) SetReadDeadline(t time.Time) error  { return nil }
func (e *end) SetWriteDeadline(t time.Time) error { return nil }

func pair() (*end, *end) {
	a, b := newPipe(), newPipe()
	return &end{in: b, out: a}, &end{in: a, out: b}
}

func main() {
	runtime.GOMAXPROCS(1)
	if len(os.Args) < 4 {
		die("usage", fmt.Errorf("bench_go <certificates> <scenario> <seconds>"))
	}
	dir, scenario := os.Args[1], os.Args[2]
	seconds, err := strconv.Atoi(os.Args[3])
	if err != nil {
		die("seconds", err)
	}
	budget := time.Duration(seconds) * time.Second
	if scenario == "bulk-aes256" || scenario == "bulk-chacha" {
		die("scenario", fmt.Errorf("Go chooses TLS 1.3's suite itself"))
	}
	name := "ecdsa"
	if scenario == "handshake-rsa" {
		name = "rsa"
	}
	cert, err := tls.LoadX509KeyPair(dir+"/"+name+".pem", dir+"/"+name+".key")
	if err != nil {
		die("the certificate", err)
	}
	caPem, err := os.ReadFile(dir + "/" + name + "-ca.pem")
	if err != nil {
		die("the CA", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPem)
	groups := []tls.CurveID{tls.X25519}
	server := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: groups}
	resume := scenario == "resume"
	client := &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13,
		CurvePreferences: groups}
	if resume {
		client.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	}

	var clientNs, serverNs time.Duration
	var count, total uint64
	// One connection: both handshakes; then, for a resumption's ticket, a byte from the server, which the client's
	// read takes with the NewSessionTicket before it.
	connect := func(count bool) (*tls.Conn, *tls.Conn, *end, *end) {
		ce, se := pair()
		var s *tls.Conn
		done := make(chan error, 1)
		go func() {
			se.start()
			s = tls.Server(se, server)
			err := s.Handshake()
			if err == nil && resume {
				_, err = s.Write([]byte{1})
			}
			se.stop()
			done <- err
		}()
		ce.start()
		c := tls.Client(ce, client)
		if err := c.Handshake(); err != nil {
			die("the client's handshake", err)
		}
		if resume {
			var b [1]byte
			if _, err := io.ReadFull(c, b[:]); err != nil {
				die("the ticket", err)
			}
		}
		ce.stop()
		if err := <-done; err != nil {
			die("the server's handshake", err)
		}
		if c.ConnectionState().DidResume != (resume && count) {
			die("resumption", fmt.Errorf("DidResume is %v", c.ConnectionState().DidResume))
		}
		if count {
			clientNs += ce.busy
			serverNs += se.busy
		}
		return c, s, ce, se
	}
	start := time.Now()
	switch scenario {
	case "handshake-ecdsa", "handshake-rsa", "resume":
		if resume {
			connect(false)
		}
		for time.Since(start) < budget {
			connect(true)
			count++
		}
	case "bulk-aes128":
		c, s, ce, se := connect(false)
		if c.ConnectionState().CipherSuite != tls.TLS_AES_128_GCM_SHA256 {
			die("the suite", fmt.Errorf("%x", c.ConnectionState().CipherSuite))
		}
		ce.busy, se.busy = 0, 0
		data := bytes.Repeat([]byte{0x5a}, chunk)
		got := make([]byte, chunk)
		begin := time.Now()
		for time.Since(begin) < budget {
			ce.start()
			if _, err := c.Write(data); err != nil {
				die("write", err)
			}
			ce.stop()
			se.start()
			if _, err := io.ReadFull(s, got); err != nil {
				die("read", err)
			}
			se.stop()
			count++
			total += chunk
		}
		clientNs, serverNs = ce.busy, se.busy
	default:
		die("scenario", fmt.Errorf("unknown"))
	}
	fmt.Printf("{\"impl\": \"Go %s crypto/tls\", \"scenario\": \"%s\", \"count\": %d, \"bytes\": %d, \"client_ns\": %d, \"server_ns\": %d}\n",
		runtime.Version()[2:], scenario, count, total, clientNs.Nanoseconds(), serverNs.Nanoseconds())
}
