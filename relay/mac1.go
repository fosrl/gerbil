package relay

import (
	"crypto/subtle"

	"golang.org/x/crypto/blake2s"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// A WireGuard handshake initiation doesn't say which peer it is for, so the
// relay used to send each one to every destination of the sender's mapping.
// A client with hundreds of sites on one exit node then turned every
// handshake into hundreds of packets, and every handshake retry into
// hundreds more.
//
// The initiation's mac1 field is a MAC over the message keyed by the
// responder's public key (WireGuard whitepaper, section 5.4.4), so knowing the
// candidate destinations' public keys is enough to tell which one an
// initiation is for, without any private key. Destinations that come with a
// publicKey are matched this way; an initiation that matches none of them
// still goes to every destination, as before.
const (
	wgLabelMAC1               = "mac1----"
	wgHandshakeInitiationSize = 148
	// wgInitiationMAC1Offset is where mac1 starts: it covers every byte
	// before it.
	wgInitiationMAC1Offset = 116
)

// mac1Key is BLAKE2s-256("mac1----" || responder public key), the key the
// responder uses to check mac1.
type mac1Key [blake2s.Size]byte

// newMAC1Key derives the mac1 key for a base64 WireGuard public key.
func newMAC1Key(publicKey string) (*mac1Key, bool) {
	pub, err := wgtypes.ParseKey(publicKey)
	if err != nil {
		return nil, false
	}
	h, _ := blake2s.New256(nil)
	h.Write([]byte(wgLabelMAC1))
	h.Write(pub[:])
	var k mac1Key
	h.Sum(k[:0])
	return &k, true
}

// matches reports whether initiation's mac1 was made for the responder this
// key belongs to. initiation must be a full handshake initiation.
func (k *mac1Key) matches(initiation []byte) bool {
	mac, _ := blake2s.New128(k[:])
	mac.Write(initiation[:wgInitiationMAC1Offset])
	var sum [blake2s.Size128]byte
	mac.Sum(sum[:0])
	return subtle.ConstantTimeCompare(sum[:], initiation[wgInitiationMAC1Offset:wgInitiationMAC1Offset+blake2s.Size128]) == 1
}

// withMAC1Keys fills in the mac1 key of each destination that has a public
// key, in place, and returns dests.
func withMAC1Keys(dests []PeerDestination) []PeerDestination {
	for i := range dests {
		dests[i].mac1 = nil
		if dests[i].PublicKey == "" {
			continue
		}
		if k, ok := newMAC1Key(dests[i].PublicKey); ok {
			dests[i].mac1 = k
		}
	}
	return dests
}

// initiationDestinations returns the destinations a handshake initiation is
// for: those whose public key its mac1 was made with, or every destination if
// none match (no keys known, or a key that has changed since the mapping was
// sent).
func initiationDestinations(initiation []byte, dests []PeerDestination) (matched []PeerDestination, ok bool) {
	if len(initiation) != wgHandshakeInitiationSize {
		return dests, false
	}
	for _, d := range dests {
		if d.mac1 != nil && d.mac1.matches(initiation) {
			matched = append(matched, d)
		}
	}
	if len(matched) == 0 {
		return dests, false
	}
	return matched, true
}
