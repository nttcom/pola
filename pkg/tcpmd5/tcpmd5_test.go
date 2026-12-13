// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package tcpmd5_test

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/tcpmd5"
)

func TestNewPeer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		address string
		key     string
		want    string
		wantErr string
	}{
		{name: "IPv4 literal", address: "192.0.2.1", key: "k", want: "192.0.2.1/32"},
		{name: "IPv6 literal", address: "2001:db8::1", key: "k", want: "2001:db8::1/128"},
		{name: "prefix is masked", address: "192.0.2.77/24", key: "k", want: "192.0.2.0/24"},
		{name: "key of 80 bytes", address: "192.0.2.1", key: strings.Repeat("k", 80), want: "192.0.2.1/32"},
		{name: "key of 81 bytes", address: "192.0.2.1", key: strings.Repeat("k", 81), wantErr: "1-80 bytes"},
		{name: "empty key", address: "192.0.2.1", key: "", wantErr: "1-80 bytes"},
		{name: "host name", address: "peer.example", key: "k", wantErr: "neither an IP literal"},
		{name: "IPv4-mapped", address: "::ffff:192.0.2.1", key: "k", wantErr: "IPv4-mapped"},
		{name: "zone", address: "fe80::1%eth0", key: "k", wantErr: "zone"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p, err := tcpmd5.NewPeer(tt.address, tt.key)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, p.Prefix.String())
		})
	}
}

func TestCovers(t *testing.T) {
	t.Parallel()

	peers := []tcpmd5.Peer{
		{Prefix: netip.MustParsePrefix("192.0.2.1/32"), Key: "k"},
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Key: "k"},
		{Prefix: netip.MustParsePrefix("fe80::/64"), Key: "k"},
	}

	tests := map[string]struct {
		peers []tcpmd5.Peer
		addr  string
		want  bool
	}{
		"zoned link-local":  {peers: peers, addr: "fe80::1%eth0", want: true},
		"zoned unlisted":    {peers: peers, addr: "fe81::1%eth0", want: false},
		"host entry":        {peers: peers, addr: "192.0.2.1", want: true},
		"inside a prefix":   {peers: peers, addr: "198.51.100.77", want: true},
		"unlisted peer":     {peers: peers, addr: "192.0.2.2", want: false},
		"IPv4-mapped peer":  {peers: peers, addr: "::ffff:192.0.2.1", want: true},
		"no configured key": {peers: nil, addr: "192.0.2.1", want: false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tcpmd5.Covers(tt.peers, netip.MustParseAddr(tt.addr)))
		})
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()

	peer := func(address string) tcpmd5.Peer {
		p, err := tcpmd5.NewPeer(address, "k")
		require.NoError(t, err)

		return p
	}

	tests := []struct {
		name    string
		listen  string
		peers   []tcpmd5.Peer
		wantErr string
	}{
		{name: "no peers", listen: "192.0.2.1"},
		{name: "same family", listen: "192.0.2.1", peers: []tcpmd5.Peer{peer("192.0.2.2"), peer("198.51.100.0/24")}},
		{name: "IPv6", listen: "::", peers: []tcpmd5.Peer{peer("2001:db8::/32")}},
		{name: "IPv4 peer on IPv6 listener", listen: "::", peers: []tcpmd5.Peer{peer("192.0.2.2")}, wantErr: "family"},
		{name: "zero prefix", listen: "::", peers: []tcpmd5.Peer{{Key: "k"}}, wantErr: "invalid"},
		{name: "IPv6 peer on IPv4 listener", listen: "0.0.0.0", peers: []tcpmd5.Peer{peer("2001:db8::1")}, wantErr: "family"},
		{name: "duplicate", listen: "192.0.2.1", peers: []tcpmd5.Peer{peer("192.0.2.2"), peer("192.0.2.2/32")}, wantErr: "duplicate address 192.0.2.2/32"},
		{name: "same address different length", listen: "192.0.2.1", peers: []tcpmd5.Peer{peer("192.0.2.0/24"), peer("192.0.2.0/25")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := tcpmd5.Validate(netip.MustParseAddr(tt.listen), tt.peers)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}

			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestKeyNeverRendered(t *testing.T) {
	t.Parallel()

	p, err := tcpmd5.NewPeer("192.0.2.1", "s3cret-value")
	require.NoError(t, err)

	for _, rendered := range []string{
		fmt.Sprint(p), fmt.Sprintf("%v", p), fmt.Sprintf("%+v", p), fmt.Sprintf("%#v", p), fmt.Sprintf("%q", p.Key),
	} {
		assert.NotContains(t, rendered, "s3cret-value")
	}

	text, err := p.Key.MarshalText()
	require.NoError(t, err)
	assert.NotContains(t, string(text), "s3cret-value")
}
