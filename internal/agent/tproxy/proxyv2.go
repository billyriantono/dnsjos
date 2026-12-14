package tproxy

import (
	"bytes"
	"encoding/binary"
	"net/netip"
)

// PROXY protocol v2 (https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt).
const (
	proxyV2Signature = "\r\n\r\n\x00\r\nQUIT\n"
	proxyV2Version   = 0x21 // version 2, command PROXY
	proxyFamTCP4     = 0x11
	proxyFamUDP4     = 0x12
	proxyFamTCP6     = 0x21
	proxyFamUDP6     = 0x22
)

// proxyHeader builds a PROXY v2 header for a query forwarded to dnsdist.
func proxyHeader(src, dst netip.AddrPort, tcp bool) []byte {
	srcAddr, dstAddr := src.Addr().Unmap(), dst.Addr().Unmap()
	var fam byte
	switch {
	case srcAddr.Is4() && tcp:
		fam = proxyFamTCP4
	case srcAddr.Is4():
		fam = proxyFamUDP4
	case tcp:
		fam = proxyFamTCP6
	default:
		fam = proxyFamUDP6
	}
	addrLen := 4
	if !srcAddr.Is4() {
		addrLen = 16
	}
	var b bytes.Buffer
	b.Grow(16 + 2*addrLen + 4)
	b.WriteString(proxyV2Signature)
	b.WriteByte(proxyV2Version)
	b.WriteByte(fam)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(2*addrLen+4))
	b.Write(l[:])
	if srcAddr.Is4() {
		s4, d4 := srcAddr.As4(), dstAddr.As4()
		b.Write(s4[:])
		b.Write(d4[:])
	} else {
		s16, d16 := srcAddr.As16(), dstAddr.As16()
		b.Write(s16[:])
		b.Write(d16[:])
	}
	var ports [4]byte
	binary.BigEndian.PutUint16(ports[0:2], src.Port())
	binary.BigEndian.PutUint16(ports[2:4], dst.Port())
	b.Write(ports[:])
	return b.Bytes()
}
