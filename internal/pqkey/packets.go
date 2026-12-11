// Package pqkey is PQPG's key format v2 for the Core and OQS engines: a
// transferable public key built from RFC 9580 packets (section 10.1), with
// PQPG's own key and signature version (Version) and 2-octet algorithm IDs
// from internal/crypto. OpenPGP tools do not read it; if PQPG's algorithms
// ever get IANA code points, converting to real OpenPGP v6 needs only a new
// version, the IANA IDs and new signatures.
//
// The package encodes, parses and verifies. It does no I/O and keeps no
// private keys beyond the signer callbacks it is given.
package pqkey

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Packet tags (RFC 9580 section 5).
const (
	tagSignature    = 2
	tagPublicKey    = 6
	tagUserID       = 13
	tagPublicSubkey = 14
)

// maxPacketLen bounds a single packet. The largest public keys in the
// registry (Classic McEliece) are about 1.3 MB.
const maxPacketLen = 4 << 20

// ErrMalformed is wrapped by every parse error, except the refusal of a key
// with a retired algorithm, which wraps crypto.ErrRetired.
var ErrMalformed = errors.New("malformed PQPG data")

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

type packet struct {
	tag  byte
	body []byte
}

// appendPacket appends a packet with an OpenPGP header (new format, RFC
// 9580 section 4.2.1) to b.
func appendPacket(b []byte, tag byte, body []byte) []byte {
	b = append(b, 0xC0|tag)
	b = appendLength(b, len(body))
	return append(b, body...)
}

// appendLength appends an OpenPGP length (one, two or five octets).
func appendLength(b []byte, n int) []byte {
	switch {
	case n < 192:
		return append(b, byte(n)) // #nosec G115 -- n < 192
	case n < 8384:
		n -= 192
		return append(b, byte(n>>8)+192, byte(n)) // #nosec G115 -- n < 8192
	default:
		return binary.BigEndian.AppendUint32(append(b, 0xFF), uint32(n)) // #nosec G115 -- bounded by maxPacketLen
	}
}

// readLength reads an OpenPGP length from b. Partial lengths (224-254) are
// refused: they are only allowed in data packets. Lengths must be in their
// shortest form, so every key has exactly one encoding.
func readLength(b []byte) (n, used int, err error) {
	if len(b) == 0 {
		return 0, 0, malformed("missing length")
	}
	switch c := int(b[0]); {
	case c < 192:
		return c, 1, nil
	case c < 224:
		if len(b) < 2 {
			return 0, 0, malformed("truncated length")
		}
		n = (c-192)<<8 + int(b[1]) + 192
		return n, 2, nil
	case c == 255:
		if len(b) < 5 {
			return 0, 0, malformed("truncated length")
		}
		v := binary.BigEndian.Uint32(b[1:5])
		if v < 8384 {
			return 0, 0, malformed("length not in its shortest form")
		}
		if v > maxPacketLen {
			return 0, 0, malformed("packet of %d octets is too long", v)
		}
		return int(v), 5, nil
	default:
		return 0, 0, malformed("partial body lengths are not allowed")
	}
}

// parsePackets splits b into packets. Only new-format headers are accepted.
func parsePackets(b []byte) ([]packet, error) {
	var out []packet
	for len(b) > 0 {
		if b[0]&0xC0 != 0xC0 {
			return nil, malformed("not a new-format packet header (0x%02x)", b[0])
		}
		tag := b[0] & 0x3F
		n, used, err := readLength(b[1:])
		if err != nil {
			return nil, err
		}
		b = b[1+used:]
		if n > len(b) {
			return nil, malformed("packet body truncated")
		}
		out = append(out, packet{tag: tag, body: b[:n]})
		b = b[n:]
	}
	return out, nil
}

// Signature subpacket types (RFC 9580 section 5.2.3.7). PQPG uses the
// OpenPGP numbers; the values of the preference subpackets are PQPG registry
// IDs (internal/crypto), one octet each.
const (
	subCreationTime      = 2
	subKeyExpiration     = 9
	subPreferredHash     = 21
	subPreferredCompress = 22
	subReasonRevocation  = 29
	subKeyFlags          = 27
	subIssuerFingerprint = 33
	subIntendedRecipient = 35
	subPreferredAEAD     = 39
	subCritical          = 0x80
)

// Key flags (RFC 9580 section 5.2.3.29).
const (
	FlagCertify       = 0x01
	FlagSign          = 0x02
	FlagEncryptComms  = 0x04
	FlagEncryptStored = 0x08
)

type subpacket struct {
	typ      byte
	critical bool
	data     []byte
}

func appendSubpackets(b []byte, subs []subpacket) []byte {
	for _, s := range subs {
		b = appendLength(b, len(s.data)+1)
		t := s.typ
		if s.critical {
			t |= subCritical
		}
		b = append(b, t)
		b = append(b, s.data...)
	}
	return b
}

func parseSubpackets(b []byte) ([]subpacket, error) {
	var out []subpacket
	for len(b) > 0 {
		n, used, err := readLength(b)
		if err != nil {
			return nil, err
		}
		b = b[used:]
		if n == 0 || n > len(b) {
			return nil, malformed("bad subpacket length")
		}
		out = append(out, subpacket{typ: b[0] &^ subCritical, critical: b[0]&subCritical != 0, data: b[1:n]})
		b = b[n:]
	}
	return out, nil
}
