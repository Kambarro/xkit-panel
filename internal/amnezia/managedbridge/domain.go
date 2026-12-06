package managedbridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/protocol"
	xquic "github.com/xtls/xray-core/common/protocol/quic"
	xtls "github.com/xtls/xray-core/common/protocol/tls"
)

const (
	sniffTimeout        = 200 * time.Millisecond
	domainLookupTimeout = 500 * time.Millisecond
	maxTLSRecord        = 5 + 16384
)

// verifiedTLSName peeks at one bounded ClientHello without consuming bytes or
// replacing the original destination. Server-first, truncated and opaque flows
// fall back to IP routing. A server name alone is not evidence of its address.
func (b *Bridge) verifiedTLSName(ctx context.Context, client *bufio.Reader, dst netip.Addr) bool {
	record, err := client.Peek(1)
	if err != nil || record[0] != 22 {
		return false
	}
	record, err = client.Peek(5)
	if err != nil {
		return false
	}
	size := 5 + int(binary.BigEndian.Uint16(record[3:5]))
	if size > maxTLSRecord {
		return false
	}
	record, err = client.Peek(size)
	if err != nil {
		return false
	}
	hello, err := xtls.SniffTLS(record)
	if err != nil {
		return false
	}
	return b.domainMatchesIP(ctx, hello.Domain(), dst)
}

// collectQUICName buffers a bounded first flight. The pinned Xray sniffer
// accepts concatenated datagrams and decrypts in place; only the scratch copy
// is parsed, and the original datagrams retain their boundaries and bytes.
func (b *Bridge) collectQUICName(ctx context.Context, client udpReader, first []byte, dst netip.Addr) ([][]byte, bool) {
	packets := [][]byte{first}
	if len(first) < 1200 || first[0]&0xc0 != 0xc0 {
		return packets, false
	}
	payload := bytes.Clone(first)
	deadline := time.Now().Add(sniffTimeout)
	defer client.SetReadDeadline(time.Time{})
	for {
		hello, err := xquic.SniffQUIC(bytes.Clone(payload))
		if err == nil {
			return packets, b.domainMatchesIP(ctx, hello.Domain(), dst)
		}
		if (err != protocol.ErrProtoNeedMoreData && err != common.ErrNoClue) || len(packets) >= 4 || time.Now().After(deadline) {
			return packets, false
		}
		_ = client.SetReadDeadline(deadline)
		next := make([]byte, b.mtu+1)
		n, err := client.Read(next)
		if err != nil {
			return packets, false
		}
		if n > b.mtu {
			return packets, false // oversized datagrams are not forwarded
		}
		packets = append(packets, next[:n])
		if n == 0 {
			return packets, false
		}
		payload = append(payload, next[:n]...)
	}
}

type udpReader interface {
	Read([]byte) (int, error)
	SetReadDeadline(time.Time) error
}

func (b *Bridge) domainMatchesIP(ctx context.Context, host string, dst netip.Addr) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if len(host) > 253 || !strings.Contains(host, ".") || isProtectedDestination(dst) {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, domainLookupTimeout)
	defer cancel()
	ips, err := b.resolveIP(lookupCtx, "ip4", host+".")
	if err != nil || lookupCtx.Err() != nil {
		return false
	}
	for _, ip := range ips {
		if ip.Unmap() == dst {
			return true
		}
	}
	return false
}
