// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/binary"
	"encoding/json/v2"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Split-tunnel domains. A listed domain covers its subdomains, whose
// addresses are only known once an application asks for them. The system
// sends its questions to the VPN resolvers through the tunnel, so their
// answers cross the engine (WireGuard, Stealth) or the OpenVPN packet
// bridge on their way back: the gate reads them there.
//
//   - Include mode (splitmap.go): a missing route would be a leak, and every
//     change of the routes makes macOS reset connections. The routes never
//     change: the gate answers with addresses of a pool that is routed into
//     the tunnel from the start, and translates the packets.
//   - Exclude mode (splithold.go): only the system can send a packet outside
//     the tunnel, so the real address needs a route. The gate keeps the
//     answer until the provider has set it; without it, the traffic stays in
//     the VPN.

// splitGate looks at the packets of a tunnel with split-tunnel domains.
type splitGate interface {
	// inbound takes a packet on its way to the system, which it may rewrite
	// in place, and returns the length to deliver, 0 for none. deliver
	// receives the packets handed over later, from any goroutine; packet
	// itself is never retained.
	inbound(packet []byte, deliver func(packet []byte)) int
	// outbound takes a packet on its way to the tunnel, which it may rewrite
	// in place, and returns the length to send, 0 for none.
	outbound(packet []byte) int
	// route reserves an include route or confirms an exclude route.
	// A full table refuses a new reservation.
	route(address netip.Addr) bool
	// next supplies an exclusion batch. done commits or rolls back the
	// latest batch in either mode. take serves packets for OpenVPN.
	next(timeout time.Duration) (string, int32)
	done(result int32)
	take() []byte
	close()
}

// A gate reads what the network sends, in the process whose routes keep the
// listed domains on their side of the tunnel: a panic there costs the packet,
// not the extension. The gates release their lock on the way.

func gateInbound(gate splitGate, packet []byte, deliver func(packet []byte)) (length int) {
	defer func() {
		if gatePanicked(recover()) {
			length = 0
		}
	}()
	return gate.inbound(packet, deliver)
}

func gateOutbound(gate splitGate, packet []byte) (length int) {
	defer func() {
		if gatePanicked(recover()) {
			length = 0
		}
	}()
	return gate.outbound(packet)
}

var gatePanicLog rateLimit

func gatePanicked(cause any) bool {
	if cause == nil {
		return false
	}
	if gatePanicLog.allow(time.Second) {
		logCode(logError, logSplitPanic)
	}
	return true
}

const (
	splitMaxDomains = 64
	splitMaxDirect  = 256 // prefixes of the configuration
	// In exclude mode:
	splitMaxAliases = 1 << 14 // links from covered names
	splitMaxChain   = 16      // aliases followed in one answer
	splitMaxAnswer  = 32      // addresses taken from one answer
)

type splitConfig struct {
	Mode      string   `json:"mode"`
	Domains   []string `json:"domains"`
	Resolvers []string `json:"resolvers"`
	// Include mode: the pool of substitutes, routed into the tunnel, and the
	// prefixes whose addresses are left as they are.
	Pool   string   `json:"pool"`
	Direct []string `json:"direct"`
}

// newSplitGate decodes the configuration of fuze_split_open. The provider
// validated the policy: only what the gate relies on is checked again.
func newSplitGate(data []byte) (splitGate, error) {
	var config splitConfig
	if len(data) == 0 || len(data) > maxProfileSize ||
		json.Unmarshal(data, &config, json.RejectUnknownMembers(true)) != nil ||
		len(config.Domains) == 0 || len(config.Domains) > splitMaxDomains ||
		len(config.Resolvers) == 0 || len(config.Resolvers) > maxWireGuardResolver ||
		len(config.Direct) > splitMaxDirect {
		return nil, errInvalidConfig
	}
	var names splitNames
	for _, domain := range config.Domains {
		if domain == "" || len(domain) > 253 || domain != strings.ToLower(domain) ||
			strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
			return nil, errInvalidConfig
		}
		names.domains = append(names.domains, domain)
	}
	var resolvers []netip.Addr
	for _, text := range config.Resolvers {
		resolver, err := netip.ParseAddr(text)
		if err != nil || resolver.Zone() != "" || resolver.Is4In6() {
			return nil, errInvalidConfig
		}
		resolvers = append(resolvers, resolver)
	}
	switch config.Mode {
	case "include":
		return newSplitMap(names, resolvers, config.Pool, config.Direct)
	case "exclude":
		if config.Pool == "" && len(config.Direct) == 0 {
			return newSplitHold(names, resolvers), nil
		}
	}
	return nil, errInvalidConfig
}

// splitNames are the names the policy covers: the listed domains, their
// subdomains, and in exclude mode the targets of their aliases (follow),
// which the system asks for by itself once their address has expired. (In
// include mode the system never learns them, see splitMap.messageLocked.)
type splitNames struct {
	domains []string
	aliases map[string]struct{}                      // reachable targets until expires
	links   map[string]map[splitAlias]splitAliasTime // owner -> record and expiry
	count   int                                      // links, including shared targets
	expires splitAliasTime                           // earliest expiry on each clock
}

type splitAlias struct {
	kind   uint16
	target string
}

// On Darwin the monotonic clock pauses during sleep. Count sleep towards the
// life of a link, but never let a backward wall-clock adjustment extend it.
type splitAliasTime struct {
	awake time.Time
	wall  time.Time
}

func splitAliasNow() splitAliasTime {
	now := time.Now()
	return splitAliasTime{awake: now, wall: now.Round(0)}
}

func (until splitAliasTime) expired(now splitAliasTime) bool {
	return !now.awake.Before(until.awake) || !now.wall.Before(until.wall)
}

// Links learned on opposite sides of a clock adjustment can expire in
// different orders on the two clocks. Either minimum must trigger a prune.
func (earliest *splitAliasTime) include(until splitAliasTime) {
	if earliest.awake.IsZero() || until.awake.Before(earliest.awake) {
		earliest.awake = until.awake
	}
	if earliest.wall.IsZero() || until.wall.Before(earliest.wall) {
		earliest.wall = until.wall
	}
}

func (n *splitNames) listed(name string) bool {
	return slices.ContainsFunc(n.domains, func(domain string) bool {
		return name == domain || len(name) > len(domain) && strings.HasSuffix(name, domain) &&
			name[len(name)-len(domain)-1] == '.'
	})
}

func (n *splitNames) covers(name string) bool {
	_, alias := n.aliases[name]
	return alias || n.listed(name)
}

// prune rebuilds reachability from the policy roots. A shared target can
// outlive one of its parents, but a cycle cannot keep itself covered.
func (n *splitNames) prune(now splitAliasTime) {
	clear(n.aliases)
	n.count, n.expires = 0, splitAliasTime{}
	var queue []string
	for owner := range n.links {
		if n.listed(owner) {
			queue = append(queue, owner)
		}
	}
	for index := 0; index < len(queue); index++ {
		owner := queue[index]
		for link, until := range n.links[owner] {
			if until.expired(now) {
				delete(n.links[owner], link)
				continue
			}
			n.count++
			n.expires.include(until)
			if !n.covers(link.target) {
				n.aliases[link.target] = struct{}{}
				queue = append(queue, link.target)
			}
		}
	}
	for owner, links := range n.links {
		if len(links) == 0 || !n.covers(owner) {
			delete(n.links, owner)
		}
	}
}

func (n *splitNames) expire(now splitAliasTime) {
	if n.count != 0 && n.expires.expired(now) {
		n.prune(now)
	}
}

func (m *dnsMessage) inetAnswer(record dnsRecord) bool {
	return record.answer && binary.BigEndian.Uint16(m.wire[record.start+2:]) == dnsClassINET
}

// TTL zero and values with the high bit set are not cacheable.
func (m *dnsMessage) aliasTTL(record dnsRecord) time.Duration {
	ttl := int32(binary.BigEndian.Uint32(m.wire[record.start+4:]))
	return time.Duration(max(ttl, 0)) * time.Second
}

// remember keeps a link only when its owner is itself covered beyond this
// answer.
func (n *splitNames) remember(m *dnsMessage, record dnsRecord, now splitAliasTime) {
	ttl := m.aliasTTL(record)
	if ttl == 0 || n.listed(record.target) {
		return
	}
	link := splitAlias{record.kind, record.target}
	links := n.links[record.owner]
	if _, known := links[link]; !known {
		if n.count >= splitMaxAliases {
			return
		}
		if links == nil {
			links = make(map[splitAlias]splitAliasTime)
			n.links[record.owner] = links
		}
		n.count++
	}
	// The DNS cache of macOS (mDNSResponder) uses a record for this long, and
	// asks for the target by itself until then.
	kept := max(ttl+ttl/4+2*time.Second, 15*time.Second)
	until := splitAliasTime{awake: now.awake.Add(kept), wall: now.wall.Add(kept)}
	links[link] = until
	n.aliases[record.target] = struct{}{}
	n.expires.include(until)
}

// A complete new set of records replaces the old targets of the same
// owner and type, even before expiry. Restore the renewed links before
// pruning so their children stay reachable. An address alone does not
// refresh or revoke a link.
func (n *splitNames) replace(m *dnsMessage, now splitAliasTime) {
	type rrset struct {
		owner string
		kind  uint16
	}
	renewed := map[rrset]map[string]bool{}
	for _, record := range m.records {
		if !m.inetAnswer(record) || len(n.links[record.owner]) == 0 {
			continue
		}
		switch record.kind {
		case dnsTypeCNAME, dnsTypeSVCB, dnsTypeHTTPS:
		default:
			continue
		}
		set := rrset{record.owner, record.kind}
		if renewed[set] == nil {
			renewed[set] = map[string]bool{}
		}
		renewed[set][record.target] = m.aliasTTL(record) > 0
	}
	changed := false
	for set, targets := range renewed {
		for link := range n.links[set.owner] {
			if link.kind == set.kind && !targets[link.target] {
				delete(n.links[set.owner], link)
				n.count--
				changed = true
			}
		}
	}
	if changed {
		n.walk(m, now, true)
		n.prune(now)
	}
}

// coversMessage reports whether a covered name is asked for, or met on the
// way from another name to its addresses. The other sections do not count:
// many names have a name server of a listed domain.
func (n *splitNames) coversMessage(m *dnsMessage) bool {
	return slices.ContainsFunc(m.questions, n.covers) ||
		slices.ContainsFunc(m.records, func(record dnsRecord) bool {
			return record.answer && (n.covers(record.owner) || record.target != "" && n.covers(record.target))
		})
}

// walk follows the links of this answer in any order. Keep the targets
// reachable only within the answer separate from the cached ones.
func (n *splitNames) walk(m *dnsMessage, now splitAliasTime, cache bool) map[string]struct{} {
	reached := map[string]struct{}{}
	leads := func(name string) bool {
		_, ok := reached[name]
		return ok || n.covers(name)
	}
	for range splitMaxChain {
		found := len(reached) + len(n.aliases)
		for _, record := range m.records {
			if m.inetAnswer(record) && record.target != "" && leads(record.owner) {
				reached[record.target] = struct{}{}
				if cache && n.covers(record.owner) {
					n.remember(m, record, now)
				}
			}
		}
		if len(reached)+len(n.aliases) == found {
			break
		}
	}
	return reached
}

// follow walks from the covered names of an answer along their aliases,
// remembers the targets as long as there is room, and returns the addresses
// this leads to. Never the other way: anybody can make a name of theirs an
// alias of a listed domain, and would choose what leaves the VPN.
func (n *splitNames) follow(m *dnsMessage, now splitAliasTime) (addresses []netip.Addr) {
	n.expire(now)
	if m.wire[3]&dnsCode != 0 {
		return nil
	}
	cache := m.wire[2]&dnsTruncated == 0
	if cache && n.count > 0 {
		n.replace(m, now)
	}
	reached := n.walk(m, now, cache)
	for _, record := range m.records {
		_, seen := reached[record.owner]
		if m.inetAnswer(record) && (seen || n.covers(record.owner)) {
			addresses = record.addresses(addresses)
		}
	}
	return addresses
}

// addresses adds those of the record, with the hints of HTTPS and SVCB: a
// client may use them at once.
func (r *dnsRecord) addresses(known []netip.Addr) []netip.Addr {
	add := func(data []byte, size int) {
		for ; len(data) >= size && len(known) < splitMaxAnswer; data = data[size:] {
			address, _ := netip.AddrFromSlice(data[:size])
			if address = address.Unmap(); address.IsGlobalUnicast() && !slices.Contains(known, address) {
				known = append(known, address)
			}
		}
	}
	switch r.kind {
	case dnsTypeA:
		add(r.data, 4)
	case dnsTypeAAAA:
		add(r.data, 16)
	case dnsTypeSVCB, dnsTypeHTTPS:
		_, offset, _ := readDNSName(r.data, 2) // never compressed
		for offset > 0 && offset+4 <= len(r.data) {
			key, value := binary.BigEndian.Uint16(r.data[offset:]), r.data[offset+4:]
			size := int(binary.BigEndian.Uint16(r.data[offset+2:]))
			if size > len(value) {
				break
			}
			switch key {
			case 4: // ipv4hint
				add(value[:size], 4)
			case 6: // ipv6hint
				add(value[:size], 16)
			}
			offset += 4 + size
		}
	}
	return known
}

// Names by which a system or a browser decides to encrypt its questions to
// a resolver: the gate would no longer see any answer. They get none.
//   - DDR (RFC 9462): the encrypted endpoint of the system's resolver;
//   - the canary domain of Firefox, whose absence turns its default
//     encrypted DNS off (not the one a user chose).
func isDiscoveryName(name string) bool {
	return name == "_dns.resolver.arpa" || name == "use-application-dns.net"
}

const (
	dnsHeaderLength = 12

	dnsTypeA     = 1
	dnsTypeNS    = 2
	dnsTypeCNAME = 5
	dnsTypeSOA   = 6
	dnsTypeNULL  = 10
	dnsTypePTR   = 12
	dnsTypeMX    = 15
	dnsTypeAAAA  = 28
	dnsTypeSRV   = 33
	dnsTypeDNAME = 39
	dnsTypeSVCB  = 64
	dnsTypeHTTPS = 65
	dnsTypeANY   = 255

	dnsTruncated         = 0x02 // in the third byte of the header
	dnsAuthenticated     = 0x20 // in the fourth one
	dnsCode              = 0x0f // there too
	dnsCodeServerFailure = 2

	dnsFirstQuestion   = 0xc000 | dnsHeaderLength // pointer to its name
	dnsAddressRecord   = 16                       // length of an A record with such a pointer
	dnsClassINET       = 1
	dnsRecordHeaderEnd = 10 // type, class, TTL and data length
)

type dnsRecord struct {
	owner  string
	kind   uint16
	answer bool   // in the answer section
	target string // CNAME, SVCB and HTTPS
	name   int    // offset of the owner
	start  int    // offset of the type field
	data   []byte // RDATA, in the message
}

// dnsMessage is a view of one answer of a resolver: names in lowercase
// without a trailing dot, and offsets to change it in place.
type dnsMessage struct {
	wire      []byte
	questions []string
	kind      uint16 // type of the first question
	end       int    // offset after the questions
	records   []dnsRecord
}

// isDNSAnswer reports whether wire is an answer to a standard query.
func isDNSAnswer(wire []byte) bool {
	return len(wire) >= dnsHeaderLength && wire[2]&0xf8 == 0x80
}

// readDNSMessage reads the message of isDNSAnswer. Without ok, the records
// end before their count, or one of them cannot be read; the questions are
// valid when end is not 0.
func readDNSMessage(wire []byte) (m dnsMessage, ok bool) {
	m.wire = wire
	offset := dnsHeaderLength
	for index := range int(binary.BigEndian.Uint16(wire[4:])) {
		name, next, valid := readDNSName(wire, offset)
		if !valid || next+4 > len(wire) {
			return m, false
		}
		if index == 0 {
			m.kind = binary.BigEndian.Uint16(wire[next:])
		}
		m.questions = append(m.questions, name)
		offset = next + 4
	}
	m.end = offset
	answers := int(binary.BigEndian.Uint16(wire[6:]))
	count := answers + int(binary.BigEndian.Uint16(wire[8:])) + int(binary.BigEndian.Uint16(wire[10:]))
	for index := range count {
		owner, start, valid := readDNSName(wire, offset)
		if !valid || start+dnsRecordHeaderEnd > len(wire) {
			return m, false
		}
		data, name := start+dnsRecordHeaderEnd, offset
		offset = data + int(binary.BigEndian.Uint16(wire[start+8:]))
		if offset > len(wire) {
			return m, false
		}
		record := dnsRecord{owner: owner, kind: binary.BigEndian.Uint16(wire[start:]), answer: index < answers,
			name: name, start: start, data: wire[data:offset:offset]}
		switch record.kind {
		case dnsTypeCNAME:
			var end int
			record.target, end, valid = readDNSName(wire[:offset], data)
			valid = valid && end == offset
		case dnsTypeSVCB, dnsTypeHTTPS:
			record.target, _, valid = readDNSName(wire[:offset], data+2)
		}
		if !valid {
			return m, false
		}
		m.records = append(m.records, record)
	}
	return m, true
}

// readDNSName reads the name at offset and returns the offset after it. A
// compression pointer must lead backwards, so the walk ends.
func readDNSName(wire []byte, offset int) (name string, next int, ok bool) {
	text := make([]byte, 0, 64)
	limit := offset
	for {
		if offset >= len(wire) {
			return "", 0, false
		}
		length := int(wire[offset])
		switch {
		case length == 0:
			if next == 0 {
				next = offset + 1
			}
			return strings.ToLower(string(text)), next, true
		case length < 0x40:
			end := offset + 1 + length
			if end > len(wire) || len(text)+length > 254 {
				return "", 0, false
			}
			if len(text) > 0 {
				text = append(text, '.')
			}
			text = append(text, wire[offset+1:end]...)
			offset = end
		case length >= 0xc0:
			if offset+2 > len(wire) {
				return "", 0, false
			}
			if next == 0 {
				next = offset + 2
			}
			offset = int(binary.BigEndian.Uint16(wire[offset:]) & 0x3fff)
			if offset >= limit {
				return "", 0, false
			}
			limit = offset
		default:
			return "", 0, false
		}
	}
}

// strip leaves only the questions of the message, with this response code,
// and returns its new length. What follows is cleared: over TCP, the length
// of a message cannot change.
func (m *dnsMessage) strip(code byte) int {
	m.wire[2] &^= dnsTruncated
	m.wire[3] = m.wire[3]&^(dnsAuthenticated|dnsCode) | code
	clear(m.wire[6:dnsHeaderLength])
	clear(m.wire[m.end:])
	return m.end
}

// truncate leaves only the questions, to be asked again over TCP.
func (m *dnsMessage) truncate() int {
	size := m.strip(0)
	m.wire[2] |= dnsTruncated
	return size
}

// regroup leaves the questions and gives the first one what the answer
// section has for the target of an alias, except addresses and aliases.
// False, and nothing changed, when this data cannot move.
func (m *dnsMessage) regroup() (size int, ok bool) {
	var records []byte
	count := uint16(0)
	for index := range m.records {
		record := &m.records[index]
		if !record.answer {
			continue
		}
		switch record.kind {
		case dnsTypeA, dnsTypeAAAA, dnsTypeSVCB, dnsTypeHTTPS, dnsTypeCNAME, dnsTypeDNAME:
			continue
		}
		if !record.movable() {
			return 0, false
		}
		records = binary.BigEndian.AppendUint16(records, dnsFirstQuestion)
		records = append(records, m.wire[record.start:record.start+dnsRecordHeaderEnd+len(record.data)]...)
		count++
	}
	if m.end+len(records) > len(m.wire) {
		return 0, false
	}
	truncated := m.wire[2] & dnsTruncated
	size = m.strip(m.wire[3] & dnsCode)
	m.wire[2] |= truncated
	binary.BigEndian.PutUint16(m.wire[6:], count)
	return size + copy(m.wire[size:], records), true
}

// movable reports whether the data means the same elsewhere in the message:
// no name in it ends with a pointer to another one. Only the types below may
// have such names (RFC 3597).
func (r *dnsRecord) movable() bool {
	offset, names := 0, 1
	switch r.kind {
	case dnsTypeNS, dnsTypePTR:
	case dnsTypeMX:
		offset = 2
	case dnsTypeSRV:
		offset = 6
	case dnsTypeSOA:
		names = 2
	default:
		return true
	}
	for range names {
		for {
			if offset >= len(r.data) || r.data[offset] >= 0x40 {
				return false
			}
			length := int(r.data[offset])
			offset += 1 + length
			if length == 0 {
				break
			}
		}
	}
	return true
}

// answer leaves the questions and gives the first one these addresses, in the
// room of the records they come from.
func (m *dnsMessage) answer(addresses [][4]byte, ttl uint32) int {
	size := m.strip(0)
	if size+len(addresses)*dnsAddressRecord > len(m.wire) {
		return m.strip(dnsCodeServerFailure) // records owned by the root
	}
	binary.BigEndian.PutUint16(m.wire[6:], uint16(len(addresses)))
	for _, address := range addresses {
		record := m.wire[size:]
		binary.BigEndian.PutUint16(record, dnsFirstQuestion)
		binary.BigEndian.PutUint16(record[2:], dnsTypeA)
		binary.BigEndian.PutUint16(record[4:], dnsClassINET)
		binary.BigEndian.PutUint32(record[6:], ttl)
		binary.BigEndian.PutUint16(record[10:], 4)
		copy(record[12:], address[:])
		size += dnsAddressRecord
	}
	return size
}
