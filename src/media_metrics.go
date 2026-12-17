package main

import (
	"sync"
	"sync/atomic"
	"time"
)

type mediaStatus struct {
	Active           int64 `json:"active"`
	Waiting          int64 `json:"waiting"`
	Connecting       int64 `json:"connecting"`
	Pending          int64 `json:"pending"`
	Bps5             int64 `json:"bps5"`
	Bps15            int64 `json:"bps15"`
	Bps60            int64 `json:"bps60"`
	FirstResponseMs  int64 `json:"firstResponseMs"`
	MaxPendingMs     int64 `json:"maxPendingMs"`
	PartialTransfers int64 `json:"partialTransfers"`
}

type mediaBucket struct {
	second int64
	bytes  atomic.Int64
}

type mediaCounters struct {
	active, waiting, connecting, pending, first, maxGap, partial atomic.Int64
	buckets                                                      [61]atomic.Pointer[mediaBucket]
}

var mediaTotals mediaCounters

// Recycle a slot once a second. Delayed writers cannot overwrite newer samples.
func (m *mediaCounters) record(sec, n int64) {
	slot := &m.buckets[uint64(sec)%61]
	for {
		b := slot.Load()
		if b != nil && b.second >= sec {
			if b.second == sec {
				b.bytes.Add(n)
			}
			return
		}
		next := &mediaBucket{second: sec}
		next.bytes.Store(n)
		if slot.CompareAndSwap(b, next) {
			return
		}
	}
}

func (m *mediaCounters) status(sec int64) mediaStatus {
	s := mediaStatus{
		Active: m.active.Load(), Waiting: m.waiting.Load(), Connecting: m.connecting.Load(),
		Pending: m.pending.Load(), FirstResponseMs: m.first.Load(),
		MaxPendingMs: m.maxGap.Load(), PartialTransfers: m.partial.Load(),
	}
	for i := range m.buckets {
		b := m.buckets[i].Load()
		if b == nil {
			continue
		}
		age := sec - b.second
		if age < 1 || age > 60 {
			continue
		}
		n := b.bytes.Load()
		s.Bps60 += n
		if age <= 15 {
			s.Bps15 += n
		}
		if age <= 5 {
			s.Bps5 += n
		}
	}
	s.Bps5 /= 5
	s.Bps15 /= 15
	s.Bps60 /= 60
	return s
}

// Guarded by the relay's per-connection lock. Control frames never signal
// progress, but every chunk of a fragmented binary message does.
type mediaProgress struct {
	up, down, since, last, firstSent int64
	replied, writing                 bool
}

func (p *mediaProgress) sent(n, now int64) {
	if !p.replied && p.firstSent == 0 {
		p.firstSent = now
	}
	p.up += n
	if p.since == 0 && p.up >= mediaMinPendingUp {
		p.since = now
		mediaTotals.pending.Add(1)
	}
}

func (p *mediaProgress) gap(now int64) {
	if p.since == 0 {
		return
	}
	gap := (now - max(p.since, p.last)) / int64(time.Millisecond)
	for old := mediaTotals.maxGap.Load(); gap > old; old = mediaTotals.maxGap.Load() {
		if mediaTotals.maxGap.CompareAndSwap(old, gap) {
			break
		}
	}
}

func (p *mediaProgress) received(n, now int64, dc int) {
	if !p.replied && p.firstSent > 0 {
		mediaTotals.first.Store(max(0, now-p.firstSent) / int64(time.Millisecond))
	}
	p.replied = true
	p.gap(now)
	p.last = now
	if p.since == 0 {
		p.up = 0
		return
	}
	p.down += n
	if p.down >= mediaMinMeaningfulDown {
		p.finish()
		p.up, p.down, p.since = 0, 0, 0
		globalMediaCircuitBreaker.RecordResponsive(dc)
	}
}

func (p *mediaProgress) stalled(now int64, limit time.Duration) bool {
	return !p.writing && p.since > 0 && now-max(p.since, p.last) >= int64(limit)
}

func (p *mediaProgress) finish() {
	if p.since != 0 {
		mediaTotals.pending.Add(-1)
	}
}

type mediaRoute struct {
	dc   int
	host string
}

type mediaSpeed struct {
	bps     int64
	samples int
	updated time.Time
	epoch   uint64
}

var mediaSpeeds = struct {
	sync.RWMutex
	values map[mediaRoute]mediaSpeed
}{values: make(map[mediaRoute]mediaSpeed)}

type mediaSample struct {
	dc      int
	host    string
	epoch   uint64
	last    time.Time
	bytes   int64
	elapsed time.Duration
}

// Use active receive time only, excluding setup, client writes and idle gaps.
func (s *mediaSample) delivered(arrived, delivered time.Time, n int) {
	gap := arrived.Sub(s.last)
	s.last = delivered
	if gap <= 0 || gap > 2*time.Second {
		return
	}
	s.elapsed += gap
	s.bytes += int64(n)
	if s.bytes < 256<<10 || s.elapsed < 50*time.Millisecond {
		return
	}
	rate := int64(float64(s.bytes) / s.elapsed.Seconds())
	s.elapsed, s.bytes = 0, 0
	if s.epoch != currentNetworkEpoch() || !isCFFrontHost(s.host) {
		return
	}
	storeMediaSpeed(mediaRoute{s.dc, s.host}, s.epoch, rate, arrived)
}

func storeMediaSpeed(k mediaRoute, epoch uint64, rate int64, now time.Time) {
	mediaSpeeds.Lock()
	defer mediaSpeeds.Unlock()
	old, exists := mediaSpeeds.values[k]
	if !exists && len(mediaSpeeds.values) >= routeHealthCap {
		var victim mediaRoute
		var oldest time.Time
		for key, v := range mediaSpeeds.values {
			if oldest.IsZero() || v.updated.Before(oldest) {
				oldest, victim = v.updated, key
			}
		}
		delete(mediaSpeeds.values, victim)
	}
	if old.epoch != epoch || now.Sub(old.updated) > domainHealthDecay {
		old = mediaSpeed{}
	}
	if old.samples > 0 {
		rate = (3*old.bps + rate) / 4
	}
	mediaSpeeds.values[k] = mediaSpeed{rate, old.samples + 1, now, epoch}
}

// A proven fast transfer can break a near tie within the healthy tier.
// The maximum RTT discount is 10%. Chat rankings and PoP remain independent.
func mediaRankRTT(dc int, host string, rtt time.Duration, now time.Time) time.Duration {
	mediaSpeeds.RLock()
	v := mediaSpeeds.values[mediaRoute{dc, host}]
	mediaSpeeds.RUnlock()
	if v.samples < 3 || v.epoch != currentNetworkEpoch() || now.Sub(v.updated) > domainHealthDecay {
		return rtt
	}
	return rtt - time.Duration(float64(rtt)*0.1*float64(v.bps)/float64(v.bps+1<<20))
}
