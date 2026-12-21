package tun

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

func buildTestQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{
			{
				Name:  dnsmessage.MustNewName(name),
				Type:  qtype,
				Class: dnsmessage.ClassINET,
			},
		},
	}
	raw, err := msg.Pack()
	require.NoError(t, err)
	return raw
}

func buildTestResp(t *testing.T, id uint16, name string, rcode dnsmessage.RCode) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 id,
			Response:           true,
			RecursionDesired:   true,
			RecursionAvailable: true,
			RCode:              rcode,
		},
		Questions: []dnsmessage.Question{
			{
				Name:  dnsmessage.MustNewName(name),
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
			},
		},
	}
	if rcode == dnsmessage.RCodeSuccess {
		msg.Answers = []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName(name),
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				Body: &dnsmessage.AResource{A: [4]byte{192, 168, 1, 10}},
			},
		}
	}
	raw, err := msg.Pack()
	require.NoError(t, err)
	return raw
}

func TestDNSCache(t *testing.T) {
	t.Parallel()

	t.Run("hit rewrites transaction ID and matches case-insensitively", func(t *testing.T) {
		t.Parallel()
		c := newDNSCache()
		q1 := buildTestQuery(t, 0x1234, "erp.office.local.", dnsmessage.TypeA)
		resp := buildTestResp(t, 0x1234, "erp.office.local.", dnsmessage.RCodeSuccess)
		c.set(q1, resp)

		q2 := buildTestQuery(t, 0xABCD, "ERP.OFFICE.LOCAL.", dnsmessage.TypeA)
		got, hit := c.get(q2)
		require.True(t, hit)
		require.GreaterOrEqual(t, len(got), 12)
		assert.Equal(t, byte(0xAB), got[0])
		assert.Equal(t, byte(0xCD), got[1])
	})

	t.Run("positive entry expires after default TTL", func(t *testing.T) {
		t.Parallel()
		now := time.Now()
		c := newDNSCache()
		c.now = func() time.Time { return now }

		q := buildTestQuery(t, 1, "app.internal.", dnsmessage.TypeA)
		c.set(q, buildTestResp(t, 1, "app.internal.", dnsmessage.RCodeSuccess))

		now = now.Add(defaultDNSCacheTTL + time.Second)
		_, hit := c.get(q)
		assert.False(t, hit)
	})

	t.Run("negative NXDOMAIN expires faster", func(t *testing.T) {
		t.Parallel()
		now := time.Now()
		c := newDNSCache()
		c.now = func() time.Time { return now }

		q := buildTestQuery(t, 2, "missing.internal.", dnsmessage.TypeA)
		c.set(q, buildTestResp(t, 2, "missing.internal.", dnsmessage.RCodeNameError))

		now = now.Add(negativeDNSCacheTTL - time.Second)
		_, hit := c.get(q)
		assert.True(t, hit)

		now = now.Add(2 * time.Second)
		_, hit = c.get(q)
		assert.False(t, hit)
	})

	t.Run("SERVFAIL is never cached", func(t *testing.T) {
		t.Parallel()
		c := newDNSCache()
		q := buildTestQuery(t, 3, "flaky.internal.", dnsmessage.TypeA)
		c.set(q, buildTestResp(t, 3, "flaky.internal.", dnsmessage.RCodeServerFailure))
		_, hit := c.get(q)
		assert.False(t, hit)
	})

	t.Run("cache respects max capacity bound", func(t *testing.T) {
		t.Parallel()
		c := newDNSCache()
		for i := 0; i < maxDNSCacheEntries+50; i++ {
			name := fmt.Sprintf("host-%d.internal.", i)
			q := buildTestQuery(t, uint16(i), name, dnsmessage.TypeA)
			c.set(q, buildTestResp(t, uint16(i), name, dnsmessage.RCodeSuccess))
		}
		assert.LessOrEqual(t, len(c.entries), maxDNSCacheEntries)
	})
}
