package mitm

import (
	"container/list"
	"sync"
)

// maxCachedCerts bounds the leaf-cert cache; the least recently used host is
// evicted first, so a long session visiting many hosts stays flat in memory.
const maxCachedCerts = 1024

// certLRU is a size-bounded, concurrency-safe host → leaf cert cache.
type certLRU struct {
	mu    sync.Mutex
	order *list.List // front = most recently used
	items map[string]*list.Element
}

type certLRUEntry struct {
	host string
	cert *cachedCert
}

func (c *certLRU) Load(host string) (*cachedCert, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[host]
	if !ok {
		return nil, false
	}
	c.order.MoveToFront(el)
	return el.Value.(*certLRUEntry).cert, true
}

func (c *certLRU) Store(host string, cert *cachedCert) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.items == nil {
		c.items = make(map[string]*list.Element)
		c.order = list.New()
	}
	if el, ok := c.items[host]; ok {
		el.Value.(*certLRUEntry).cert = cert
		c.order.MoveToFront(el)
		return
	}
	c.items[host] = c.order.PushFront(&certLRUEntry{host: host, cert: cert})
	if c.order.Len() > maxCachedCerts {
		oldest := c.order.Back()
		c.order.Remove(oldest)
		delete(c.items, oldest.Value.(*certLRUEntry).host)
	}
}

func (c *certLRU) Delete(host string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[host]; ok {
		c.order.Remove(el)
		delete(c.items, host)
	}
}

func (c *certLRU) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}
