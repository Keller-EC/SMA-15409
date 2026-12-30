// mockws emulates the SonicWall SMA1000 WorkPlace /wsproxy websocket tunnel
// for the CVE-2026-15409 Docker lab.
//
// MODE=vuln     accepts any host:port supplied in the query string (SSRF) and
//               tunnels raw bytes to it, framed as base64 text websocket
//               messages exactly like the SMA Connect Agent protocol.
// MODE=patched  fixed firmware behaviour: only the local management listener
//               (127.0.0.1:22) is reachable, every other target gets HTTP 403.
package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

var (
	mode      = envOr("MODE", "vuln")
	listen    = envOr("LISTEN", ":8080")
	readyData = []byte{0x0b, 0x00, 0x00, 0x00, 0x00}
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/wsproxy", handleWS)
	mux.HandleFunc("/workplace/wsproxy", handleWS)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if mode == "vuln" {
			// Ready only once the Erlang distribution listener is up.
			conn, err := net.DialTimeout("tcp", "127.0.0.1:1050", time.Second)
			if err != nil {
				http.Error(w, "erlang node starting", http.StatusServiceUnavailable)
				return
			}
			conn.Close()
		}
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "ok\n")
	})
	log.Printf("mockws mode=%s listen=%s", mode, listen)
	log.Fatal(http.ListenAndServe(listen, mux))
}

func handleWS(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "websocket required", http.StatusBadRequest)
		return
	}
	innerHost := r.URL.Query().Get("host")
	innerPort, err := strconv.Atoi(r.URL.Query().Get("port"))
	if err != nil || innerPort < 1 || innerPort > 65535 {
		http.Error(w, "bad port", http.StatusBadRequest)
		return
	}
	if mode == "patched" {
		if innerHost != "127.0.0.1" || innerPort != 22 {
			http.Error(w, "forbidden target", http.StatusForbidden)
			return
		}
	}
	target := net.JoinHostPort(innerHost, strconv.Itoa(innerPort))
	up, err := net.Dial("tcp", target)
	if err != nil {
		http.Error(w, "upstream connect failed", http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		up.Close()
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}

	sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + wsGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n" +
		"Sec-WebSocket-Protocol: binary\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		conn.Close()
		up.Close()
		return
	}
	if err := rw.Flush(); err != nil {
		conn.Close()
		up.Close()
		return
	}

	br := rw.Reader
	var writeMu sync.Mutex
	// SMA Connect Agent ready frame: raw binary, consumed by the client.
	if err := writeWS(conn, 0x2, readyData, &writeMu); err != nil {
		conn.Close()
		up.Close()
		return
	}

	done := make(chan struct{})
	go func() { // websocket client -> inner TCP
		defer close(done)
		for {
			op, payload, err := readWS(br)
			if err != nil {
				up.Close()
				return
			}
			switch op {
			case 0x8:
				up.Close()
				return
			case 0x9:
				_ = writeWS(conn, 0xA, payload, &writeMu)
			case 0x1:
				dec, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(payload)))
				if derr != nil {
					continue
				}
				if _, err := up.Write(dec); err != nil {
					up.Close()
					return
				}
			case 0x2:
				if _, err := up.Write(payload); err != nil {
					up.Close()
					return
				}
			}
		}
	}()

	buf := make([]byte, 32*1024)
	for { // inner TCP -> websocket client (base64 text frame)
		n, err := up.Read(buf)
		if n > 0 {
			enc := make([]byte, base64.StdEncoding.EncodedLen(n))
			base64.StdEncoding.Encode(enc, buf[:n])
			if werr := writeWS(conn, 0x1, enc, &writeMu); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	conn.Close()
	up.Close()
	<-done
}

func readWS(br *bufio.Reader) (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return 0, nil, err
	}
	op := h[0] & 0x0f
	masked := h[1]&0x80 != 0
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if n > 64<<20 {
		return 0, nil, io.ErrShortBuffer
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(br, p); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range p {
			p[i] ^= mask[i%4]
		}
	}
	return op, p, nil
}

func writeWS(conn net.Conn, op byte, payload []byte, mu *sync.Mutex) error {
	mu.Lock()
	defer mu.Unlock()
	hdr := []byte{0x80 | op}
	switch {
	case len(payload) <= 125:
		hdr = append(hdr, byte(len(payload)))
	case len(payload) <= 65535:
		hdr = append(hdr, 126)
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(payload)))
	default:
		hdr = append(hdr, 127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(len(payload)))
	}
	_, err := conn.Write(append(hdr, payload...))
	return err
}
