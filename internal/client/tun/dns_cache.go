package tun

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	defaultDNSCacheTTL  = 60 * time.Second
	negativeDNSCacheTTL = 10 * time.Second
	maxDNSCacheEntries  = 1024
)

type dnsCacheEntry struct {
	packet    []byte
	expiresAt time.Time
}

// dnsCache is a lightweight bounded in-memory DNS wire cache scoped to a single TUN stack.
// Hits rewrite the 2-byte DNS transaction ID so repeated lookups avoid opening Yamux streams.
type dnsCache struct {
	mu      sync.RWMutex
	entries map[string]dnsCacheEntry
	now     func() time.Time
}

func newDNSCache() *dnsCache {
	return &dnsCache{
		entries: make(map[string]dnsCacheEntry),
		now:     time.Now,
	}
}

func parseDNSQueryKey(rawQuery []byte) (key string, txID [2]byte, ok bool) {
	if len(rawQuery) < 12 {
		return "", txID, false
	}
	var p dnsmessage.Parser
	if _, err := p.Start(rawQuery); err != nil {
		return "", txID, false
	}
	q, err := p.Question()
	if err != nil {
		return "", txID, false
	}
	txID[0] = rawQuery[0]
	txID[1] = rawQuery[1]
	name := strings.ToLower(q.Name.String())
	return name + "|" + strconv.Itoa(int(q.Type)), txID, true
}

func (c *dnsCache) get(rawQuery []byte) ([]byte, bool) {
	key, txID, ok := parseDNSQueryKey(rawQuery)
	if !ok {
		return nil, false
	}

	c.mu.RLock()
	entry, found := c.entries[key]
	c.mu.RUnlock()
	if !found {
		return nil, false
	}

	if c.now().After(entry.expiresAt) {
		c.mu.Lock()
		if cur, still := c.entries[key]; still && c.now().After(cur.expiresAt) {
			delete(c.entries, key)
		}
		c.mu.Unlock()
		return nil, false
	}

	out := make([]byte, len(entry.packet))
	copy(out, entry.packet)
	out[0] = txID[0]
	out[1] = txID[1]
	return out, true
}

func (c *dnsCache) set(rawQuery, rawResp []byte) {
	if len(rawResp) < 12 {
		return
	}
	key, _, ok := parseDNSQueryKey(rawQuery)
	if !ok {
		return
	}

	var p dnsmessage.Parser
	hdr, err := p.Start(rawResp)
	if err != nil || hdr.Truncated {
		return
	}

	var ttl time.Duration
	switch hdr.RCode {
	case dnsmessage.RCodeSuccess:
		ttl = defaultDNSCacheTTL
	case dnsmessage.RCodeNameError:
		ttl = negativeDNSCacheTTL
	default:
		// Never cache SERVFAIL or transient errors.
		return
	}

	stored := make([]byte, len(rawResp))
	copy(stored, rawResp)
	now := c.now()

	c.mu.Lock()
	if len(c.entries) >= maxDNSCacheEntries {
		for k, e := range c.entries {
			if now.After(e.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxDNSCacheEntries {
			// Drop one arbitrary entry to enforce the upper memory bound.
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}
	c.entries[key] = dnsCacheEntry{
		packet:    stored,
		expiresAt: now.Add(ttl),
	}
	c.mu.Unlock()
}
