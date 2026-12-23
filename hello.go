package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"time"
)

// hybridSize is the minimum size of the post-quantum ClientHello. Browsers send
// 1.7 kB or more; Go alone may fit in one segment and miss reassembly bugs.
const hybridSize = 1700

const extPadding = 21 // RFC 7685

// recorder is a net.Conn that keeps what is written and never answers.
type recorder struct{ bytes.Buffer }

var errRecorded = errors.New("recorded")

func (r *recorder) Read([]byte) (int, error)         { return 0, errRecorded }
func (r *recorder) Close() error                     { return nil }
func (r *recorder) LocalAddr() net.Addr              { return nil }
func (r *recorder) RemoteAddr() net.Addr             { return nil }
func (r *recorder) SetDeadline(time.Time) error      { return nil }
func (r *recorder) SetReadDeadline(time.Time) error  { return nil }
func (r *recorder) SetWriteDeadline(time.Time) error { return nil }

// clientHello returns the TLS record holding a real ClientHello from crypto/tls.
// Certificates do not matter: the handshake is never completed.
func clientHello(host string, groups ...tls.CurveID) ([]byte, error) {
	var r recorder
	err := tls.Client(&r, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		CurvePreferences:   groups,
	}).Handshake()
	if !errors.Is(err, errRecorded) {
		return nil, err
	}
	return r.Bytes(), nil
}

// pad grows a ClientHello record to size bytes with the padding extension,
// replacing any padding already there.
func pad(hello []byte, size int) ([]byte, error) {
	errBad := errors.New("malformed ClientHello")
	p := 5 + 4 + 2 + 32 // record header, handshake header, version, random
	skip := func(lenBytes int) bool {
		if p+lenBytes > len(hello) {
			return false
		}
		n := int(hello[p])
		if lenBytes == 2 {
			n = int(binary.BigEndian.Uint16(hello[p:]))
		}
		p += lenBytes + n
		return p <= len(hello)
	}
	// session id, cipher suites, compression methods
	if !skip(1) || !skip(2) || !skip(1) || p+2 > len(hello) {
		return nil, errBad
	}
	head := hello[9:p]
	var exts []byte
	for q := p + 2; q < len(hello); {
		if q+4 > len(hello) {
			return nil, errBad
		}
		end := q + 4 + int(binary.BigEndian.Uint16(hello[q+2:]))
		if end > len(hello) {
			return nil, errBad
		}
		if binary.BigEndian.Uint16(hello[q:]) != extPadding {
			exts = append(exts, hello[q:end]...)
		}
		q = end
	}
	n := size - 9 - len(head) - 2 - len(exts) - 4
	if n < 0 {
		return nil, errors.New("ClientHello already larger than the target size")
	}
	exts = binary.BigEndian.AppendUint16(exts, extPadding)
	exts = binary.BigEndian.AppendUint16(exts, uint16(n))
	exts = append(exts, make([]byte, n)...)

	bodyLen := len(head) + 2 + len(exts)
	out := append([]byte{}, hello[:3]...)
	out = binary.BigEndian.AppendUint16(out, uint16(bodyLen+4))
	out = append(out, 1, byte(bodyLen>>16), byte(bodyLen>>8), byte(bodyLen))
	out = append(out, head...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(exts)))
	return append(out, exts...), nil
}

// hellos builds the three messages compared by the diagnosis.
func hellos(host string) (classic, hybrid, padded []byte, err error) {
	if classic, err = clientHello(host, tls.X25519); err != nil {
		return
	}
	if hybrid, err = clientHello(host, tls.X25519MLKEM768, tls.X25519); err != nil {
		return
	}
	if len(hybrid) < hybridSize {
		if hybrid, err = pad(hybrid, hybridSize); err != nil {
			return
		}
	}
	padded, err = pad(classic, len(hybrid))
	return
}
