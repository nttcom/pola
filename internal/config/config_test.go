// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package config_test

import (
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/internal/config"
	"github.com/nttcom/pola/pkg/logger"
	"github.com/nttcom/pola/pkg/tcpmd5"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "polad.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	return path
}

const validConfig = `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: true
    source: "gobgp"
    asn: 65000
  gobgp:
    grpcClient:
      address: "127.0.0.1"
      port: 50051
  usidMode: true
`

func TestReadConfigFile_Valid(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, validConfig)

	c, err := config.ReadConfigFile(path)
	require.NoError(t, err)
	assert.Equal(t, config.GRPCServer{Address: "127.0.0.1", Port: "50052"}, c.Global.GRPCServer)
	assert.Equal(t, &config.TED{Enable: true, Source: "gobgp", ASN: 65000}, c.Global.TED)
	v, err := c.Validate()
	require.NoError(t, err)
	assert.Equal(t, logger.LevelInfo, v.LogLevel, "an omitted log level defaults to info")
	assert.Empty(t, v.TCPMD5)
}

func TestValidate_LogLevel(t *testing.T) {
	t.Parallel()

	c, err := config.ReadConfigFile(writeConfig(t, strings.Replace(validConfig,
		`    name: "polad.log"`, "    name: \"polad.log\"\n    level: \"debug\"", 1)))
	require.NoError(t, err)

	v, err := c.Validate()
	require.NoError(t, err)
	assert.Equal(t, logger.LevelDebug, v.LogLevel)
}

// Regression test: v1.3.0 configs used kebab-case keys (grpc-server, usid-mode,
// grpc-client), which were renamed to camelCase. These must now fail loudly
// instead of silently decoding to empty values.
func TestReadConfigFile_LegacyKebabCaseKeysRejected(t *testing.T) {
	t.Parallel()

	legacyConfig := `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
  grpc-server:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  usid-mode: true
`
	path := writeConfig(t, legacyConfig)

	_, err := config.ReadConfigFile(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "grpc-server")
}

func TestReadConfigFile_RejectsDuplicateKeysAndMultipleDocuments(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		body        string
		errContains string
	}{
		"duplicate key":      {body: validConfig + "  usidMode: true\n  usidMode: false\n", errContains: "already defined"},
		"multiple documents": {body: validConfig + "---\n" + validConfig, errContains: "multiple"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := config.ReadConfigFile(writeConfig(t, tt.body))
			require.ErrorContains(t, err, tt.errContains)
		})
	}
}

func TestReadConfigFile_FileNotFound(t *testing.T) {
	t.Parallel()

	_, err := config.ReadConfigFile(filepath.Join(t.TempDir(), "does-not-exist.yaml"))
	require.Error(t, err)
	assert.ErrorIs(t, err, fs.ErrNotExist)
}

func TestConfig_Validate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		config      string
		wantErr     bool
		errContains string
	}{
		{
			name:   "valid, TED enabled",
			config: validConfig,
		},
		{
			name: "valid, TED disabled without source/asn",
			config: `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: false
`,
		},
		{
			name: "missing grpcServer.address",
			config: `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
  grpcServer:
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: false
`,
			wantErr: true,
		},
		{
			name: "missing grpcServer section entirely",
			config: `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: false
`,
			wantErr: true,
		},
		{
			name: "omitted ted section disables TED",
			config: `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
`,
			wantErr: false,
		},
		{
			name: "ted enabled without asn",
			config: `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: true
    source: "gobgp"
`,
			wantErr: true,
		},
		{
			name: "missing pcep.address",
			config: `
global:
  pcep:
    port: 4189
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: false
`,
			wantErr:     true,
			errContains: "global.pcep.address is required",
		},
		{
			name: "missing pcep.port",
			config: `
global:
  pcep:
    address: "127.0.0.1"
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: false
`,
			wantErr:     true,
			errContains: "global.pcep.port is required",
		},
		{
			name: "missing log.path",
			config: `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    name: "polad.log"
  ted:
    enable: false
`,
			wantErr:     true,
			errContains: "global.log.path is required",
		},
		{
			name: "missing log.name",
			config: `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
  ted:
    enable: false
`,
			wantErr:     true,
			errContains: "global.log.name is required",
		},
		{
			name: "ted enabled without source",
			config: `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: true
    asn: 65000
`,
			wantErr:     true,
			errContains: "global.ted.source is required when global.ted.enable is true",
		},
		{
			name: "ted enabled with unsupported source",
			config: `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: true
    source: "bmp"
    asn: 65000
`,
			wantErr:     true,
			errContains: `global.ted.source "bmp" is not supported`,
		},
		{
			name: "unsupported log.level",
			config: `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
    level: "trace"
  ted:
    enable: false
`,
			wantErr:     true,
			errContains: `global.log.level: log level "trace" is not supported`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := writeConfig(t, tt.config)
			c, err := config.ReadConfigFile(path)
			require.NoError(t, err)

			_, err = c.Validate()
			if tt.wantErr {
				assert.Error(t, err)

				if tt.errContains != "" {
					require.ErrorContains(t, err, tt.errContains)
				}

				return
			}

			require.NoError(t, err)
		})
	}
}

func TestReadConfigFile_UnquotedIntegerPort(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, validConfig)

	c, err := config.ReadConfigFile(path)
	require.NoError(t, err)
	assert.Equal(t, "50052", c.Global.GRPCServer.Port)
}

func TestPCEPTimers_AreOptionalAndDistinguishZeroFromUnset(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
    keepalive: 0
    deadTimer: 0
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: false
`)

	c, err := config.ReadConfigFile(path)
	require.NoError(t, err)
	_, err = c.Validate()
	require.NoError(t, err)
	require.NotNil(t, c.Global.PCEP.Keepalive)
	assert.Zero(t, *c.Global.PCEP.Keepalive)
	require.NotNil(t, c.Global.PCEP.DeadTimer)
	assert.Zero(t, *c.Global.PCEP.DeadTimer)
}

func TestPCEPTimers_UnsetLeavesTimersNil(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, validConfig)

	c, err := config.ReadConfigFile(path)
	require.NoError(t, err)

	assert.Nil(t, c.Global.PCEP.Keepalive)
	assert.Nil(t, c.Global.PCEP.DeadTimer)
}

func TestValidate_RejectsNonZeroDeadTimerWithZeroKeepalive(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
    keepalive: 0
    deadTimer: 120
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: false
`)

	c, err := config.ReadConfigFile(path)
	require.NoError(t, err)
	_, err = c.Validate()
	require.ErrorContains(t, err, "global.pcep.deadTimer must be 0")
}

func TestValidate_RejectsDeadTimerLessThanKeepalive(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
    keepalive: 30
    deadTimer: 10
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: false
`)

	c, err := config.ReadConfigFile(path)
	require.NoError(t, err)
	_, err = c.Validate()
	require.ErrorContains(t, err, "global.pcep.deadTimer must be greater than keepalive")
}

func TestValidate_RejectsDeadTimerLessThanDefaultKeepaliveWhenKeepaliveUnset(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
    deadTimer: 10
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: false
`)

	c, err := config.ReadConfigFile(path)
	require.NoError(t, err)
	_, err = c.Validate()
	require.ErrorContains(t, err, "global.pcep.deadTimer must be greater than keepalive")
}

func TestValidate_RejectsDeadTimerEqualToKeepalive(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
    keepalive: 30
    deadTimer: 30
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: false
`)

	c, err := config.ReadConfigFile(path)
	require.NoError(t, err)
	_, err = c.Validate()
	require.ErrorContains(t, err, "global.pcep.deadTimer must be greater than keepalive")
}

func TestValidate_RejectsKeepalive255WithDefaultedDeadTimer(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
    keepalive: 255
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: false
`)

	c, err := config.ReadConfigFile(path)
	require.NoError(t, err)
	_, err = c.Validate()
	require.ErrorContains(t, err, "global.pcep.keepalive 255 leaves no valid deadTimer")
}

func TestPCEPKeepaliveRange_ReadsConfiguredValues(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
    minKeepalive: 10
    maxKeepalive: 60
    allowNegotiation: false
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: false
`)

	c, err := config.ReadConfigFile(path)
	require.NoError(t, err)
	_, err = c.Validate()
	require.NoError(t, err)

	require.NotNil(t, c.Global.PCEP.MinKeepalive)
	assert.Equal(t, uint8(10), *c.Global.PCEP.MinKeepalive)
	require.NotNil(t, c.Global.PCEP.MaxKeepalive)
	assert.Equal(t, uint8(60), *c.Global.PCEP.MaxKeepalive)
	require.NotNil(t, c.Global.PCEP.AllowNegotiation)
	assert.False(t, *c.Global.PCEP.AllowNegotiation)
}

func TestPCEPKeepaliveRange_UnsetLeavesFieldsNil(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, validConfig)

	c, err := config.ReadConfigFile(path)
	require.NoError(t, err)

	assert.Nil(t, c.Global.PCEP.MinKeepalive)
	assert.Nil(t, c.Global.PCEP.MaxKeepalive)
	assert.Nil(t, c.Global.PCEP.AllowNegotiation)
}

func TestValidate_RejectsMinKeepaliveGreaterThanMaxKeepalive(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, `
global:
  pcep:
    address: "127.0.0.1"
    port: 4189
    minKeepalive: 60
    maxKeepalive: 10
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola/"
    name: "polad.log"
  ted:
    enable: false
`)

	c, err := config.ReadConfigFile(path)
	require.NoError(t, err)

	_, err = c.Validate()
	require.ErrorContains(t, err, "minKeepalive must be <= maxKeepalive")
}

func pcepConfig(pcepBody, port string) string {
	return `
global:
  pcep:
    address: "127.0.0.1"
    port: ` + port + `
` + pcepBody + `
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola"
    name: "polad.log"
`
}

func TestValidate_PCEPTimersAndPorts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		port    string
		body    string
		wantErr string
	}{
		{name: "defaults", port: "4189"},
		{name: "keepalive 0", port: "4189", body: "    keepalive: 0\n"},
		{name: "keepalive 0 with deadTimer 0", port: "4189", body: "    keepalive: 0\n    deadTimer: 0\n"},
		{name: "keepalive 1", port: "4189", body: "    keepalive: 1\n"},
		{name: "keepalive 63 defaults to 252", port: "4189", body: "    keepalive: 63\n"},
		{name: "keepalive 64 caps at 255", port: "4189", body: "    keepalive: 64\n"},
		{name: "keepalive 254", port: "4189", body: "    keepalive: 254\n"},
		{name: "keepalive 255", port: "4189", body: "    keepalive: 255\n", wantErr: "keepalive 255 leaves no valid deadTimer"},
		{name: "keepalive 255 with deadTimer 0", port: "4189", body: "    keepalive: 255\n    deadTimer: 0\n", wantErr: "keepalive 255"},
		{name: "deadTimer 0 with nonzero keepalive", port: "4189", body: "    keepalive: 30\n    deadTimer: 0\n", wantErr: "deadTimer must be greater than keepalive"},
		{name: "deadTimer equal to keepalive", port: "4189", body: "    keepalive: 30\n    deadTimer: 30\n", wantErr: "deadTimer must be greater than keepalive"},
		{name: "deadTimer just above keepalive", port: "4189", body: "    keepalive: 30\n    deadTimer: 31\n"},
		{name: "min and max keepalive 0", port: "4189", body: "    minKeepalive: 0\n    maxKeepalive: 0\n"},
		{name: "min above max keepalive", port: "4189", body: "    minKeepalive: 2\n    maxKeepalive: 1\n", wantErr: "minKeepalive must be <= maxKeepalive"},
		{name: "min above max deadTimer", port: "4189", body: "    minDeadTimer: 2\n    maxDeadTimer: 1\n", wantErr: "minDeadTimer must be <= maxDeadTimer"},
		{name: "minKeepalive 255", port: "4189", body: "    minKeepalive: 255\n", wantErr: "maxDeadTimer"},
		{name: "maxDeadTimer not above minKeepalive", port: "4189", body: "    minKeepalive: 10\n    maxDeadTimer: 10\n", wantErr: "maxDeadTimer"},
		{name: "maxDeadTimer 0 with minKeepalive 0", port: "4189", body: "    maxDeadTimer: 0\n"},
		{name: "port 0", port: "0", wantErr: "global.pcep.port"},
		{name: "port 1", port: "1"},
		{name: "port 65535", port: "65535"},
		{name: "port 65536", port: "65536", wantErr: "global.pcep.port"},
		{name: "port with sign", port: `"+80"`, wantErr: "global.pcep.port"},
		{name: "port not a number", port: `"http"`, wantErr: "global.pcep.port"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c, err := config.ReadConfigFile(writeConfig(t, pcepConfig(tt.body, tt.port)))
			require.NoError(t, err)

			_, err = c.Validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}

			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestValidate_TCPMD5(t *testing.T) {
	t.Parallel()

	entry := func(address, key string) string {
		return "      - address: \"" + address + "\"\n        key: \"" + key + "\"\n"
	}
	head := "    tcpMD5:\n"

	tests := []struct {
		name      string
		body      string
		wantPeers []tcpmd5.Peer
		wantErr   string
	}{
		{
			name: "host and prefix",
			body: head + entry("192.0.2.1", "k1") + entry("198.51.100.0/24", "k2"),
			wantPeers: []tcpmd5.Peer{
				{Prefix: netip.MustParsePrefix("192.0.2.1/32"), Key: "k1"},
				{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Key: "k2"},
			},
		},
		{
			name:      "max key length",
			body:      head + entry("192.0.2.1", strings.Repeat("k", 80)),
			wantPeers: []tcpmd5.Peer{{Prefix: netip.MustParsePrefix("192.0.2.1/32"), Key: tcpmd5.Key(strings.Repeat("k", 80))}},
		},
		{name: "key too long", body: head + entry("192.0.2.1", strings.Repeat("k", 81)), wantErr: "key for 192.0.2.1 must be 1-80 bytes"},
		{name: "empty key", body: head + entry("192.0.2.1", ""), wantErr: "must be 1-80 bytes"},
		{name: "bad address", body: head + entry("peer.example", "k"), wantErr: "neither an IP literal nor a CIDR prefix"},
		{name: "duplicate", body: head + entry("192.0.2.1", "k") + entry("192.0.2.1/32", "k"), wantErr: "duplicate address 192.0.2.1/32"},
		{name: "duplicate after masking", body: head + entry("192.0.2.0/24", "k") + entry("192.0.2.9/24", "k"), wantErr: "duplicate address"},
		{name: "family mismatch", body: head + entry("2001:db8::1", "k"), wantErr: "does not match the family"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c, err := config.ReadConfigFile(writeConfig(t, pcepConfig(tt.body, "4189")))
			require.NoError(t, err)

			got, err := c.Validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				assert.Equal(t, tt.wantPeers, got.TCPMD5)

				return
			}

			require.ErrorContains(t, err, tt.wantErr)
			assert.NotContains(t, err.Error(), "kkkk", "key must not leak into errors")
		})
	}
}
