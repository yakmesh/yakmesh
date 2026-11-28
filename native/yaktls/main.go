// yaktls — upstream TLS dialer for the yakgate MITM layer.
//
// Why this exists: Node's tls.connect produces an OpenSSL ClientHello that
// no browser emits (extension set/order, GREASE placement, ALPS, cert
// compression, key_share choice are all uncontrollable from JS). Challenge
// platforms score that JA3/JA4 as bot-tier, so MITM'd logins fail even when
// every byte of the request is right. uTLS with HelloChrome_Auto emits the
// real Chrome parrot — the edge sees a browser handshake.
//
// Protocol (loopback only):
//   client -> "CONNECT <ip> <port> <servername>\n"
//   shim   -> "OK <alpn>\n"      then raw bidirectional pipe
//           -> "ERR <msg>\n"     on dial/handshake failure
//
// The gate pipes its h2 client session through the returned socket, so the
// upstream leg is: Node h2 framing over a Chrome-fingerprinted TLS channel.
// Certificate verification uses the system roots + the CONNECT-provided SNI
// — the shim is the TLS terminator and MUST verify (the gate no longer sees
// the real upstream cert).
//
// Env: YAKTLS_LISTEN (default 127.0.0.1:3093), YAKTLS_PROFILE (utls ClientHelloID
//      name — default HelloChrome_Auto).
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

func helloID(name string) utls.ClientHelloID {
	switch strings.ToLower(name) {
	case "chrome", "chrome_auto", "":
		return utls.HelloChrome_Auto
	case "firefox", "firefox_auto":
		return utls.HelloFirefox_Auto
	case "chrome_120":
		return utls.HelloChrome_120
	case "chrome_133":
		return utls.HelloChrome_133
	case "randomized", "randomizedalpn":
		return utls.HelloRandomizedALPN
	default:
		log.Printf("yaktls: unknown YAKTLS_PROFILE %q — using HelloChrome_Auto", name)
		return utls.HelloChrome_Auto
	}
}

func handle(c net.Conn, prof utls.ClientHelloID) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	f := strings.Fields(strings.TrimSpace(line))
	if len(f) < 4 || len(f) > 5 || !strings.EqualFold(f[0], "CONNECT") {
		fmt.Fprintf(c, "ERR bad-request\n")
		return
	}
	addr, port, sni := f[1], f[2], f[3]
	// Optional 5th field pins the ALPN offer — "h1" narrows the Chrome
	// hello's ALPN extension to http/1.1-only (exactly what a real
	// browser sends on a dedicated wss:// leg — WS can't ride h2; RFC
	// 8441 extended-CONNECT isn't used). Without it CF negotiates h2,
	// then the gate's raw h1 upgrade bytes are unparseable upstream and
	// the socket hangs (Discord gateway wedged the browser, 2026-11-27).
	next := []string{"h2", "http/1.1"}
	pin := len(f) == 5
	if pin {
		switch strings.ToLower(f[4]) {
		case "h1", "http/1.1":
			next = []string{"http/1.1"}
		case "h2":
			next = []string{"h2"}
		}
	}

	up, err := net.DialTimeout("tcp", net.JoinHostPort(addr, port), 10*time.Second)
	if err != nil {
		fmt.Fprintf(c, "ERR dial %v\n", err)
		return
	}
	cfg := &utls.Config{
		ServerName:         sni,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         next,
		InsecureSkipVerify: false, // shim is the verifier — never skip
	}
	helloID := prof
	var uc *utls.UConn
	if pin {
		// The parrot profile's baked ALPN ext ignores cfg.NextProtos —
		// clone the spec, rewrite its ALPN ext, and apply it over a
		// HelloCustom client so the pin actually lands on the wire.
		if spec, serr := utls.UTLSIdToSpec(prof); serr == nil {
			for _, ext := range spec.Extensions {
				if a, ok := ext.(*utls.ALPNExtension); ok {
					a.AlpnProtocols = next
				}
			}
			uc = utls.UClient(up, cfg, utls.HelloCustom)
			if aerr := uc.ApplyPreset(&spec); aerr != nil {
				log.Printf("yaktls: alpn-pin ApplyPreset: %v", aerr)
				uc = nil
			}
		}
	}
	if uc == nil {
		uc = utls.UClient(up, cfg, helloID)
	}
	if err := uc.Handshake(); err != nil {
		up.Close()
		fmt.Fprintf(c, "ERR tls %v\n", err)
		return
	}
	alpn := uc.ConnectionState().NegotiatedProtocol
	if alpn == "" {
		alpn = "none"
	}
	fmt.Fprintf(c, "OK %s\n", alpn)
	c.SetDeadline(time.Time{})

	// leftover bytes the client already pipelined behind CONNECT must not
	// be dropped — seed them into the upstream direction.
	if br.Buffered() > 0 {
		go func() { io.CopyN(uc, br, int64(br.Buffered())) }()
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(uc, c); if t, ok := any(uc).(interface{ CloseWrite() error }); ok { t.CloseWrite() }; done <- struct{}{} }()
	go func() { io.Copy(c, uc); done <- struct{}{} }()
	<-done
}

func main() {
	listen := os.Getenv("YAKTLS_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:3093"
	}
	if !strings.HasPrefix(listen, "127.0.0.1") && !strings.HasPrefix(listen, "[::1]") {
		log.Fatal("yaktls: refusing non-loopback listen addr " + listen)
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		log.Fatal(err)
	}
	// ports.d claim — verifyd flags undeclared sockets; claim ours like
	// every other yakos service (live pid + ts).
	if h, herr := os.UserHomeDir(); herr == nil {
		_, ps, _ := net.SplitHostPort(listen)
		var p int
		fmt.Sscanf(ps, "%d", &p)
		claim, _ := json.Marshal(map[string]any{
			"name": "yaktls", "port": p, "pid": os.Getpid(),
			"exe": "yaktls", "ts": time.Now().Unix()})
		dir := filepath.Join(h, ".config/yakos/ports.d")
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "yaktls.json"), claim, 0o644)
	}
	log.Printf("yaktls: listening %s profile=%s", listen, os.Getenv("YAKTLS_PROFILE"))
	prof := helloID(os.Getenv("YAKTLS_PROFILE"))
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go handle(c, prof)
	}
}
