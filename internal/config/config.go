// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

// Package config loads and validates polad's configuration.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"

	"gopkg.in/yaml.v3"

	"github.com/nttcom/pola/pkg/logger"
	"github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/tcpmd5"
)

// PCEP holds the configuration for PCEP protocol settings.
type PCEP struct {
	Address          string `yaml:"address"`
	Port             string `yaml:"port"`
	Keepalive        *uint8 `yaml:"keepalive"`
	DeadTimer        *uint8 `yaml:"deadTimer"`
	MinKeepalive     *uint8 `yaml:"minKeepalive"`
	MaxKeepalive     *uint8 `yaml:"maxKeepalive"`
	MinDeadTimer     *uint8 `yaml:"minDeadTimer"`
	MaxDeadTimer     *uint8 `yaml:"maxDeadTimer"`
	AllowNegotiation *bool  `yaml:"allowNegotiation"`
	// TCPMD5 lists per-peer TCP-MD5 keys (RFC 5440 §10.2).
	TCPMD5 []TCPMD5 `yaml:"tcpMD5"`
}

// TCPMD5 holds a peer address and its shared key.
type TCPMD5 struct {
	Address string `yaml:"address"`
	Key     string `yaml:"key"`
}

// GRPCServer holds the configuration for the gRPC server.
type GRPCServer struct {
	Address string `yaml:"address"`
	Port    string `yaml:"port"`
}

// GRPCClient holds the configuration for the gRPC client.
type GRPCClient struct {
	Address string `yaml:"address"`
	Port    string `yaml:"port"`
}

// Log holds the configuration for logging.
type Log struct {
	Path  string `yaml:"path"`
	Name  string `yaml:"name"`
	Level string `yaml:"level"`
}

// GoBGP holds the configuration for GoBGP.
type GoBGP struct {
	GRPCClient GRPCClient `yaml:"grpcClient"`
}

// TED holds the configuration for TED (Traffic Engineering Database).
type TED struct {
	Enable bool   `yaml:"enable"`
	ASN    uint32 `yaml:"asn"`
	Source string `yaml:"source"`
}

// Global holds the global configuration section.
type Global struct {
	PCEP       PCEP       `yaml:"pcep"`
	GRPCServer GRPCServer `yaml:"grpcServer"`
	Log        Log        `yaml:"log"`
	TED        *TED       `yaml:"ted"`
	GoBGP      GoBGP      `yaml:"gobgp"`
	USidMode   bool       `yaml:"usidMode"`
}

// Config holds the entire configuration.
type Config struct {
	Global Global `yaml:"global"`
}

// ReadConfigFile reads and parses the config file.
func ReadConfigFile(configFile string) (Config, error) {
	c := &Config{}

	//nolint:gosec // path is explicitly provided by the operator.
	f, err := os.Open(configFile)
	if err != nil {
		return *c, fmt.Errorf("failed to open config file %q: %w", configFile, err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to close file \"%s\": %v\n", configFile, err)
		}
	}()

	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)

	if err := dec.Decode(c); err != nil {
		return *c, fmt.Errorf("failed to parse config file %q: %w", configFile, err)
	}

	return *c, nil
}

// RFC 5440 §7.3 default Keepalive.
const defaultKeepalive uint8 = 30

// TimerPolicy returns the peer timer acceptance policy.
func (p PCEP) TimerPolicy() (pcep.TimerPolicy, error) {
	tp, err := pcep.NewTimerPolicy(p.MinKeepalive, p.MaxKeepalive, p.MinDeadTimer, p.MaxDeadTimer)
	if err != nil {
		return tp, fmt.Errorf("timer bounds: %w", err)
	}

	return tp, nil
}

func (p PCEP) tcpMD5Peers() ([]tcpmd5.Peer, error) {
	var errs []error

	peers := make([]tcpmd5.Peer, 0, len(p.TCPMD5))

	for i, e := range p.TCPMD5 {
		peer, err := tcpmd5.NewPeer(e.Address, e.Key)
		if err != nil {
			errs = append(errs, fmt.Errorf("tcpMD5[%d]: %w", i, err))
			continue
		}

		peers = append(peers, peer)
	}

	if listen, err := netip.ParseAddr(p.Address); err == nil {
		if err := tcpmd5.Validate(listen, peers); err != nil {
			errs = append(errs, fmt.Errorf("tcpMD5: %w", err))
		}
	}

	return peers, errors.Join(errs...)
}

// validatePort validates a decimal TCP port in 1-65535.
func validatePort(name, port string) error {
	if port == "" {
		return fmt.Errorf("%s is required", name)
	}

	for _, r := range port {
		if r < '0' || r > '9' {
			return fmt.Errorf("%s %q must be a decimal number in 1-65535", name, port)
		}
	}

	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("%s %q must be a decimal number in 1-65535", name, port)
	}

	return nil
}

func (p PCEP) validate() ([]tcpmd5.Peer, []error) {
	var errs []error

	if p.Address == "" {
		errs = append(errs, errors.New("global.pcep.address is required"))
	}

	if err := validatePort("global.pcep.port", p.Port); err != nil {
		errs = append(errs, err)
	}

	keepalive := defaultKeepalive
	if p.Keepalive != nil {
		keepalive = *p.Keepalive
	}

	if err := pcep.ValidateTimers(keepalive, p.DeadTimer); err != nil {
		errs = append(errs, fmt.Errorf("global.pcep.%w", err))
	}

	if _, err := p.TimerPolicy(); err != nil {
		errs = append(errs, fmt.Errorf("global.pcep.%w", err))
	}

	peers, err := p.tcpMD5Peers()
	if err != nil {
		errs = append(errs, fmt.Errorf("global.pcep.%w", err))
	}

	return peers, errs
}

func (g Global) validateTED() []error {
	if g.TED == nil || !g.TED.Enable {
		return nil
	}

	var errs []error
	if g.TED.Source == "" {
		errs = append(errs, errors.New("global.ted.source is required when global.ted.enable is true"))
	}

	if g.TED.ASN == 0 {
		errs = append(errs, errors.New("global.ted.asn is required when global.ted.enable is true"))
	}

	switch g.TED.Source {
	case "gobgp":
		if g.GoBGP.GRPCClient.Address == "" {
			errs = append(errs, errors.New("global.gobgp.grpcClient.address is required when global.ted.source is gobgp"))
		}

		if err := validatePort("global.gobgp.grpcClient.port", g.GoBGP.GRPCClient.Port); err != nil {
			errs = append(errs, err)
		}
	case "":
		// already reported above
	default:
		errs = append(errs, fmt.Errorf("global.ted.source %q is not supported", g.TED.Source))
	}

	return errs
}

// Validated contains values parsed during configuration validation.
type Validated struct {
	LogLevel logger.Level
	TCPMD5   []tcpmd5.Peer
}

// Validate validates the configuration and returns its parsed values.
func (c *Config) Validate() (Validated, error) {
	tcpMD5, errs := c.Global.PCEP.validate()

	if c.Global.GRPCServer.Address == "" {
		errs = append(errs, errors.New("global.grpcServer.address is required"))
	}

	if err := validatePort("global.grpcServer.port", c.Global.GRPCServer.Port); err != nil {
		errs = append(errs, err)
	}

	if c.Global.Log.Path == "" {
		errs = append(errs, errors.New("global.log.path is required"))
	}

	if c.Global.Log.Name == "" {
		errs = append(errs, errors.New("global.log.name is required"))
	}

	logLevel, err := logger.ParseLevel(c.Global.Log.Level)
	if err != nil {
		errs = append(errs, fmt.Errorf("global.log.level: %w", err))
	}

	errs = append(errs, c.Global.validateTED()...)

	if err := errors.Join(errs...); err != nil {
		return Validated{}, err
	}

	return Validated{LogLevel: logLevel, TCPMD5: tcpMD5}, nil
}
