package protocol

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"time"
)

const (
	MsgTypeRegister      = "register"       // client -> server
	MsgTypeRegisterShare = "register_share" // share provider agent -> server
	MsgTypeConnectShare  = "connect_share"  // share consumer agent -> server
	MsgTypeAck           = "ack"            // server -> client
	MsgTypePing          = "ping"           // server -> client
	MsgTypePong          = "pong"           // client -> server

	// DataHeaderVersion is the binary data stream header version.
	DataHeaderVersion byte = 1

	// DialStatusOK indicates the share provider dialed the target successfully.
	DialStatusOK byte = 0
	// DialStatusErr indicates the share provider failed to dial or rejected the target.
	DialStatusErr byte = 1

	// ShareDNSTarget is the reserved stream target for remote DNS resolution on a ShareAgent.
	ShareDNSTarget = "dns://resolve"
)

// ShareRegisterMessage registers a CLI agent as a private network share provider.
type ShareRegisterMessage struct {
	Type       string `json:"type"`
	ShareName  string `json:"share_name"`
	ClientName string `json:"client_name,omitempty"`
	AuthToken  string `json:"auth_token"`
}

// ShareConnectMessage connects a CLI agent as a consumer to an active share provider.
type ShareConnectMessage struct {
	Type      string `json:"type"`
	ShareName string `json:"share_name"`
	AuthToken string `json:"auth_token"`
}

type RegisterMessage struct {
	Routes     map[string]string `json:"routes"`
	Modes      map[string]string `json:"modes,omitempty"`
	Type       string            `json:"type"`
	ClientID   string            `json:"client_id,omitempty"`
	ClientName string            `json:"client_name,omitempty"`
	AuthToken  string            `json:"auth_token"`
}

type AckMessage struct {
	Type  string `json:"type"`
	Error string `json:"error,omitempty"`
	OK    bool   `json:"ok"`
}

type PingMessage struct {
	Type string `json:"type"`
	Ts   int64  `json:"ts"`
}

type PongMessage struct {
	Type string `json:"type"`
	Ts   int64  `json:"ts"`
}

func SendJSON(w io.Writer, v any) error {
	return json.NewEncoder(w).Encode(v)
}

func ReadJSON(r io.Reader) (map[string]any, error) {
	var m map[string]any
	err := json.NewDecoder(r).Decode(&m)
	return m, err
}

func GetString(m map[string]any, k string) (string, error) {
	v, ok := m[k]
	if !ok {
		return "", fmt.Errorf("missing field %q", k)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("field %q not string", k)
	}
	return s, nil
}

// ------------------------
// Data stream header biner
// [1 byte version][2 byte hostname_len][hostname...]
// Setelah itu langsung raw HTTP request/response.
// ------------------------

func WriteDataHeader(w io.Writer, hostname string) error {
	if hostname == "" || len(hostname) > math.MaxUint16 {
		return errors.New("invalid hostname length")
	}
	h := []byte{DataHeaderVersion, 0, 0}
	binary.BigEndian.PutUint16(h[1:], uint16(len(hostname)))
	if _, err := w.Write(h); err != nil {
		return err
	}
	_, err := io.WriteString(w, hostname)
	return err
}

func ReadDataHeader(r io.Reader) (string, error) {
	h := make([]byte, 3)
	if _, err := io.ReadFull(r, h); err != nil {
		return "", err
	}
	if h[0] != DataHeaderVersion {
		return "", fmt.Errorf("unsupported version %d", h[0])
	}
	n := int(binary.BigEndian.Uint16(h[1:3]))
	if n <= 0 {
		return "", errors.New("empty hostname")
	}
	hn := make([]byte, n)
	if _, err := io.ReadFull(r, hn); err != nil {
		return "", err
	}
	return string(hn), nil
}

func NowMillis() int64 { return time.Now().UnixMilli() }

// WriteDialStatus writes a binary dial result frame to a share data stream.
// Format: [1 byte status: 0=OK, 1=ERR][2 byte err_len][err_msg...].
func WriteDialStatus(w io.Writer, ok bool, errMsg string) error {
	if ok {
		_, err := w.Write([]byte{DialStatusOK, 0, 0})
		return err
	}
	if len(errMsg) > math.MaxUint16 {
		errMsg = errMsg[:math.MaxUint16]
	}
	h := []byte{DialStatusErr, 0, 0}
	binary.BigEndian.PutUint16(h[1:], uint16(len(errMsg)))
	if _, err := w.Write(h); err != nil {
		return err
	}
	if errMsg == "" {
		return nil
	}
	_, err := io.WriteString(w, errMsg)
	return err
}

// ReadDialStatus reads a binary dial result frame from a share data stream.
func ReadDialStatus(r io.Reader) error {
	h := make([]byte, 3)
	if _, err := io.ReadFull(r, h); err != nil {
		return err
	}
	msgLen := int(binary.BigEndian.Uint16(h[1:3]))
	if h[0] == DialStatusOK {
		return nil
	}
	if h[0] != DialStatusErr {
		return fmt.Errorf("unknown dial status: %d", h[0])
	}
	if msgLen == 0 {
		return errors.New("remote dial failed")
	}
	buf := make([]byte, msgLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return errors.New(string(buf))
}

// WriteDNSPacket writes a length-prefixed raw DNS wire message (RFC 1035 TCP framing).
func WriteDNSPacket(w io.Writer, pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > math.MaxUint16 {
		return errors.New("invalid DNS packet length")
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(pkt)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(pkt)
	return err
}

// ReadDNSPacket reads a length-prefixed raw DNS wire message.
func ReadDNSPacket(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 {
		return nil, errors.New("empty DNS packet")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
