package relay

import (
	"bytes"
	"encoding/json"
	"net"
	"time"

	"github.com/fosrl/gerbil/internal/metrics"
	"github.com/fosrl/gerbil/logger"
)

// An address reflection request asks which address and port gerbil sees the
// sender at. Newt and olm use it to learn the public IPv6 endpoint of the socket
// their WireGuard uses, while their hole punches (and so the one endpoint
// Pangolin records for them) may be going over IPv4.
//
// It is shaped like a hole punch with an invalid key, which gerbils without this
// feature drop silently.
var reflectRequestPrefix = []byte(`{"ephemeralPublicKey":"reflect",`)

// reflectResponsePrefix starts a reply. The 8 bytes after it echo the request's
// id, and the rest is the address as ip:port.
var reflectResponsePrefix = []byte("PANGOLIN_ADDR_RSP")

// reflectIDLen is the length of the id a request carries.
const reflectIDLen = 8

type reflectRequest struct {
	ID []byte `json:"id"`
}

// buildReflectResponse returns the reply to a reflection request from addr, or
// nil if the request is malformed. A reply is never longer than its request, so
// a spoofed source address can't be used to amplify traffic.
func buildReflectResponse(request []byte, addr *net.UDPAddr) []byte {
	var req reflectRequest
	if err := json.Unmarshal(request, &req); err != nil || len(req.ID) != reflectIDLen {
		return nil
	}
	endpoint := addr.String()
	response := make([]byte, 0, len(reflectResponsePrefix)+reflectIDLen+len(endpoint))
	response = append(response, reflectResponsePrefix...)
	response = append(response, req.ID...)
	response = append(response, endpoint...)
	if len(response) > len(request) {
		return nil
	}
	return response
}

func isReflectRequest(packet []byte) bool {
	return bytes.HasPrefix(packet, reflectRequestPrefix)
}

func (s *UDPProxyServer) handleReflectRequest(packet Packet) {
	metrics.RecordUDPPacket(relayIfname, "reflect", "in")
	if !s.allowHolePunch("reflect:"+packet.remoteAddr.String(), time.Now()) {
		return
	}
	response := buildReflectResponse(packet.data, packet.remoteAddr)
	if response == nil {
		return
	}
	if _, err := s.conn.WriteToUDP(response, packet.remoteAddr); err != nil {
		logger.Debug("Failed to send reflection reply to %s: %v", packet.remoteAddr, err)
	}
}
