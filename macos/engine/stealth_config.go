// SPDX-License-Identifier: MPL-2.0

package main

import (
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/vless"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"

	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
)

// Match Xray's XHTTP defaults for mode=auto. A custom XMUX replaces the
// default object, so retain its HTTP request and reuse bounds explicitly.
func (cfg *stealthConfig) xhttp() *splithttp.Config {
	max := int32(cfg.MaxParallelConnections)
	return &splithttp.Config{
		Path: cfg.Path, Mode: cfg.Mode,
		XPaddingBytes:        &splithttp.RangeConfig{},
		XPaddingKey:          "x_padding",
		XPaddingHeader:       "X-Padding",
		XPaddingPlacement:    "queryInHeader",
		XPaddingMethod:       "repeat-x",
		UplinkHTTPMethod:     "POST",
		SessionIDPlacement:   "path",
		SeqPlacement:         "path",
		UplinkDataPlacement:  splithttp.PlacementAuto,
		UplinkDataKey:        "X-Data",
		UplinkChunkSize:      &splithttp.RangeConfig{},
		ScMaxEachPostBytes:   &splithttp.RangeConfig{},
		ScMinPostsIntervalMs: &splithttp.RangeConfig{},
		ScStreamUpServerSecs: &splithttp.RangeConfig{},
		SessionIDLength:      &splithttp.RangeConfig{},
		Xmux: &splithttp.XmuxConfig{
			MaxConcurrency:   &splithttp.RangeConfig{},
			MaxConnections:   &splithttp.RangeConfig{From: max, To: max},
			CMaxReuseTimes:   &splithttp.RangeConfig{},
			HMaxRequestTimes: &splithttp.RangeConfig{From: 600, To: 900},
			HMaxReusableSecs: &splithttp.RangeConfig{From: 1800, To: 3000},
		},
	}
}

// Single UDP inbound, single destination fixed by the activation. There is
// no DNS client, management API, routing rule, or direct outbound.
func (cfg *stealthConfig) xray(localPort uint16) *core.Config {
	security := serial.ToTypedMessage(&reality.Config{
		Fingerprint: cfg.Fingerprint, ServerName: cfg.ServerName,
		PublicKey: cfg.publicKey, ShortId: cfg.shortID[:],
		// xray-macos.patch aborts on a real-site certificate for this profile.
		SpiderX: "", SpiderY: make([]int64, 10),
	})
	stream := &internet.StreamConfig{
		ProtocolName:     "tcp",
		SecurityType:     security.Type,
		SecuritySettings: []*serial.TypedMessage{security},
	}
	if cfg.Type == "vless-reality-xhttp" {
		stream.ProtocolName = "splithttp"
		stream.TransportSettings = []*internet.TransportConfig{{
			ProtocolName: stream.ProtocolName,
			Settings:     serial.ToTypedMessage(cfg.xhttp()),
		}}
	}
	return &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			// Xray's ARM64 default buffer would otherwise be only 4 KiB.
			serial.ToTypedMessage(&policy.Config{Level: map[uint32]*policy.Policy{0: {
				Timeout: &policy.Policy_Timeout{},
				Stats:   &policy.Policy_Stats{},
				Buffer:  &policy.Policy_Buffer{Connection: 512 << 10},
			}}}),
		},
		Inbound: []*core.InboundHandlerConfig{{
			Tag: "wireguard-local",
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &xnet.PortList{Range: []*xnet.PortRange{xnet.SinglePortRange(xnet.Port(localPort))}},
				Listen:   xnet.NewIPOrDomain(xnet.LocalHostIP),
			}),
			ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
				AllowedNetworks: []xnet.Network{xnet.Network_UDP},
				RewriteAddress:  xnet.NewIPOrDomain(xnet.ParseAddress(cfg.targetHost)),
				RewritePort:     uint32(cfg.targetPort),
			}),
		}},
		Outbound: []*core.OutboundHandlerConfig{{
			Tag:            "entry",
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: stream}),
			ProxySettings: serial.ToTypedMessage(&vlessout.Config{Vnext: &protocol.ServerEndpoint{
				Address: xnet.NewIPOrDomain(xnet.IPAddress(cfg.Address.AsSlice())),
				Port:    uint32(cfg.Port),
				User: &protocol.User{Account: serial.ToTypedMessage(&vless.Account{
					Id: cfg.UUID, Encryption: "none",
				})},
			}}),
		}},
	}
}
