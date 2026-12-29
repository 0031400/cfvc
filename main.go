package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
)

const (
	headerTS     = "X-CFV-TS"
	headerNonce  = "X-CFV-Nonce"
	headerSig    = "X-CFV-Sig"
	keyPrefix    = "cfv-v1|"
	pingInterval = 30 * time.Second
	pongTimeout  = 45 * time.Second
)

type envelope struct {
	Type  string `json:"type"`
	ReqID string `json:"req_id,omitempty"`
	TS    int64  `json:"ts"`
	Data  any    `json:"data,omitempty"`
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func buildAuthHeaders(passwd string, now time.Time) (http.Header, error) {
	nonce, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	ts := strconv.FormatInt(now.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(passwd))
	mac.Write([]byte(ts))
	mac.Write([]byte(":"))
	mac.Write([]byte(nonce))
	sig := hex.EncodeToString(mac.Sum(nil))

	h := http.Header{}
	h.Set(headerTS, ts)
	h.Set(headerNonce, nonce)
	h.Set(headerSig, sig)
	return h, nil
}

type pskCipher struct {
	aead cipher.AEAD
}

func newPSKCipher(passwd string) (*pskCipher, error) {
	key := sha256.Sum256([]byte(keyPrefix + passwd))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &pskCipher{aead: aead}, nil
}

func (c *pskCipher) encrypt(plain []byte) ([]byte, error) {
	n := c.aead.NonceSize()
	out := make([]byte, n, n+len(plain)+c.aead.Overhead())
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return c.aead.Seal(out, out, plain, nil), nil
}

func (c *pskCipher) decrypt(pkt []byte) ([]byte, error) {
	n := c.aead.NonceSize()
	if len(pkt) < n+c.aead.Overhead() {
		return nil, fmt.Errorf("ciphertext too short (%d bytes)", len(pkt))
	}
	return c.aead.Open(nil, pkt[:n], pkt[n:], nil)
}

func main() {
	serverURL := flag.String("server", "wss://cfv.0031400.xyz/ws/agent", "control plane WS/WSS URL")
	passwd := flag.String("passwd", "", "client password (PSK)")
	localPort := flag.Int("port", 0, "optional reported local port")
	flag.Parse()

	if *passwd == "" {
		log.Fatalf("[demo] -passwd is required")
	}

	c, err := newPSKCipher(*passwd)
	if err != nil {
		log.Fatalf("[demo] init cipher: %v", err)
	}
	headers, err := buildAuthHeaders(*passwd, time.Now())
	if err != nil {
		log.Fatalf("[demo] build auth headers: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	dialer := websocket.Dialer{HandshakeTimeout: 15 * time.Second}
	conn, resp, err := dialer.DialContext(ctx, *serverURL, headers)
	if err != nil {
		if resp != nil {
			log.Fatalf("[demo] dial %s: HTTP %d: %v", *serverURL, resp.StatusCode, err)
		}
		log.Fatalf("[demo] dial %s: %v", *serverURL, err)
	}
	defer conn.Close()

	var writeMu sync.Mutex
	sendEncrypted := func(v any) error {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		pkt, err := c.encrypt(raw)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return conn.WriteMessage(websocket.BinaryMessage, pkt)
	}

	_ = conn.SetReadDeadline(time.Now().Add(pongTimeout))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(pongTimeout))
		return nil
	})

	go func() {
		ticker := time.NewTicker(pingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = conn.Close()
				return
			case <-ticker.C:
				writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				err := conn.WriteMessage(websocket.PingMessage, nil)
				writeMu.Unlock()
				if err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()

	reqID, _ := randomHex(8)
	hostname, _ := os.Hostname()
	req := envelope{
		Type:  "task.request",
		ReqID: reqID,
		TS:    time.Now().Unix(),
		Data: map[string]any{
			"local_port": *localPort,
			"hostname":   hostname,
			"os":         runtime.GOOS,
			"arch":       runtime.GOARCH,
		},
	}
	if err := sendEncrypted(req); err != nil {
		log.Fatalf("[demo] send task.request: %v", err)
	}

	log.Printf("[demo] connected to %s; printing server messages to stdout", *serverURL)
	for {
		msgType, data, err := conn.ReadMessage()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Fatalf("[demo] read ended: %v", err)
		}
		switch msgType {
		case websocket.BinaryMessage:
			plain, err := c.decrypt(data)
			if err != nil {
				log.Printf("[demo] decrypt error: %v", err)
				continue
			}
			fmt.Println(string(plain))
		case websocket.TextMessage:
			fmt.Println(string(data))
		}
	}
}
