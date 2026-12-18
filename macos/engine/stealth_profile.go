// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Set only by the build that verifies the Xray patches
// (-ldflags "-X main.stealthBuild=26.11.9", tools/build-engine.sh).
var stealthBuild string

// Only this bounded profile can reach the relay. In particular neither an
// Xray configuration nor a selectable local proxy can be supplied.
type stealthProfile struct {
	Address                netip.Addr `json:"address"`
	Port                   uint16     `json:"port"`
	Type                   string     `json:"type"`
	UUID                   string     `json:"uuid"`
	ServerName             string     `json:"serverName"`
	PublicKey              string     `json:"publicKey"`
	ShortID                string     `json:"shortId"`
	Fingerprint            string     `json:"fingerprint"`
	Path                   string     `json:"path"`
	Mode                   string     `json:"mode"`
	Endpoint               string     `json:"endpoint"`
	MaxParallelConnections int        `json:"maxParallelConnections"`
}

type stealthConfig struct {
	stealthProfile
	publicKey  []byte
	shortID    [8]byte
	targetHost string
	targetPort uint16
}

var (
	stealthUUID  = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	stealthPath  = regexp.MustCompile(`^/[A-Za-z0-9/_-]{1,64}$`)
	stealthLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

func validStealthName(name string) bool {
	if len(name) < 4 || len(name) > 253 || !strings.Contains(name, ".") ||
		strings.Trim(name, "0123456789.") == "" {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !stealthLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validStealthIP(address netip.Addr) bool {
	return address.IsGlobalUnicast() && address.Zone() == "" && !address.Is4In6()
}

func decodeStealth(data []byte) (*stealthConfig, error) {
	var p stealthProfile
	if json.Unmarshal(data, &p, json.RejectUnknownMembers(true)) != nil ||
		!validStealthIP(p.Address) || p.Port == 0 ||
		p.MaxParallelConnections < 1 || p.MaxParallelConnections > 3 ||
		p.Fingerprint != "chrome" || !validStealthName(p.ServerName) ||
		p.ServerName == "fuzevpn.com" || strings.HasSuffix(p.ServerName, ".fuzevpn.com") ||
		!stealthUUID.MatchString(p.UUID) || p.UUID == "00000000-0000-0000-0000-000000000000" ||
		len(p.ShortID) < 2 || len(p.ShortID) > 16 || strings.ToLower(p.ShortID) != p.ShortID {
		return nil, errInvalidConfig
	}
	switch p.Type {
	case "vless-reality-raw":
		if p.Path != "" || p.Mode != "" {
			return nil, errInvalidConfig
		}
	case "vless-reality-xhttp":
		if p.Mode != "auto" || !stealthPath.MatchString(p.Path) {
			return nil, errInvalidConfig
		}
	default:
		return nil, errInvalidConfig
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(p.PublicKey)
	if err != nil || len(p.PublicKey) != 43 || len(key) != 32 {
		return nil, errInvalidConfig
	}
	cfg := &stealthConfig{stealthProfile: p, publicKey: key}
	if _, err := hex.Decode(cfg.shortID[:], []byte(p.ShortID)); err != nil {
		return nil, errInvalidConfig
	}
	host, port, err := net.SplitHostPort(p.Endpoint)
	if err != nil {
		return nil, errInvalidConfig
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return nil, errInvalidConfig
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !validStealthIP(ip) || ip.Is6() != strings.HasPrefix(p.Endpoint, "[") {
			return nil, errInvalidConfig
		}
	} else {
		// Forward a DNS name in the VLESS destination without resolving
		// it on the physical interface.
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		if !validStealthName(host) || strings.HasPrefix(p.Endpoint, "[") {
			return nil, errInvalidConfig
		}
	}
	cfg.targetHost, cfg.targetPort = host, uint16(number)
	return cfg, nil
}
