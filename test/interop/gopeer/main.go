// gopeer is a TLS 1.3 peer built on Go's crypto/tls, used to check that
// pqembed's hybrid key exchange interoperates with an independent
// implementation. It allows exactly one key exchange group (or Go's defaults with
// -group default) and prints the group that was negotiated.
//
//	gopeer server -group X25519MLKEM768 -addr 127.0.0.1:4433
//	gopeer client -group SecP256r1MLKEM768 -addr 127.0.0.1:4433
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"time"
)

var groups = map[string]tls.CurveID{
	"X25519MLKEM768":    tls.X25519MLKEM768,
	"SecP256r1MLKEM768": tls.SecP256r1MLKEM768,
	"X25519":            tls.X25519,
	"P256":              tls.CurveP256,
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: gopeer server|client [flags]")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	group := fs.String("group", "X25519MLKEM768", "the only group to allow")
	addr := fs.String("addr", "127.0.0.1:4433", "address")
	fs.Parse(os.Args[2:])
	var ids []tls.CurveID // "default" leaves Go's own preferences
	if *group != "default" {
		id, ok := groups[*group]
		if !ok {
			log.Fatalf("unknown group %q", *group)
		}
		ids = []tls.CurveID{id}
	}
	switch os.Args[1] {
	case "server":
		server(*addr, ids)
	case "client":
		client(*addr, ids)
	default:
		log.Fatal("usage: gopeer server|client [flags]")
	}
}

func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func server(addr string, ids []tls.CurveID) {
	cfg := &tls.Config{
		Certificates:     []tls.Certificate{selfSigned()},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: ids,
	}
	ln, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("listening")
	c, err := ln.Accept()
	if err != nil {
		log.Fatal(err)
	}
	conn := c.(*tls.Conn)
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if err := conn.Handshake(); err != nil {
		log.Fatalf("handshake: %v", err)
	}
	st := conn.ConnectionState()
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil && err != io.EOF {
		log.Fatalf("read: %v", err)
	}
	fmt.Fprintf(conn, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\npqembed interop ok\r\n")
	conn.Close()
	fmt.Printf("OK server group=%s hrr=%v read=%d\n", st.CurveID, st.HelloRetryRequest, n)
}

func client(addr string, ids []tls.CurveID) {
	cfg := &tls.Config{
		InsecureSkipVerify: true, // the peer uses Mbed TLS's test certificates
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   ids,
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		log.Fatalf("handshake: %v", err)
	}
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprintf(conn, "GET / HTTP/1.0\r\n\r\n")
	b, _ := io.ReadAll(conn)
	st := conn.ConnectionState()
	if len(b) == 0 {
		log.Fatal("no application data")
	}
	fmt.Printf("OK client group=%s hrr=%v read=%d\n", st.CurveID, st.HelloRetryRequest, len(b))
}
