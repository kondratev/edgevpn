/*
Copyright © 2021-2022 Ettore Di Giacinto <mudler@mocaccino.org>
Licensed under the Apache License, Version 2.0 (the "License");
You may not use this file except in compliance with the License.
You may obtain a copy of the License at
    http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// The Ledger itself: construction, ownership configuration, and the read-only
// accessors over the current state. The gossip wire (Syncronizer/Update), the
// authorized merge, the local write path and the announce loops live in
// gossip.go, merge.go, write.go and announce.go.

package blockchain

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"sync"
	"time"
)

type Ledger struct {
	sync.Mutex
	blockchain Store

	channel io.Writer

	// Authentication / ownership (see docs/content/en/docs/explanation/authenticated-ledger.md).
	// When signer is set, writes are signed; the mode controls whether Update
	// runs the authorized merge and whether violations are dropped or logged.
	signer   Signer
	mode     OwnershipMode
	registry Registry
	ttl      time.Duration
	clock    func() time.Time
	warn     func(string, ...interface{})
}

// OwnershipMode selects how the ledger handles authenticated buckets.
type OwnershipMode int

const (
	// OwnershipOff: legacy height-wins replace; entries unsigned (default).
	OwnershipOff OwnershipMode = iota
	// OwnershipObserve: run the authorized merge but accept-and-warn on
	// violations instead of dropping (safe rollout / observation).
	OwnershipObserve
	// OwnershipEnforce: run the authorized merge and drop invalid writes.
	OwnershipEnforce
)

type Store interface {
	Add(Block)
	Len() int
	Last() Block
}

// LedgerOption configures optional ledger behaviour.
type LedgerOption func(*Ledger)

// WithSigner makes the ledger sign every write with s. Without enforcement this
// only annotates entries (so a network can pre-sign before flipping enforcement
// on); with enforcement it is required for the local node to author entries.
func WithSigner(s Signer) LedgerOption { return func(l *Ledger) { l.signer = s } }

// WithOwnership switches Update to the per-key authorized merge using the given
// policy registry, liveness window and mode (observe = log-only, enforce = drop).
func WithOwnership(mode OwnershipMode, r Registry, ttl time.Duration) LedgerOption {
	return func(l *Ledger) {
		l.mode = mode
		l.registry = r
		l.ttl = ttl
	}
}

// WithEnforcedOwnership is shorthand for WithOwnership(OwnershipEnforce, ...).
func WithEnforcedOwnership(r Registry, ttl time.Duration) LedgerOption {
	return WithOwnership(OwnershipEnforce, r, ttl)
}

// WithViolationLogger sets the sink for ownership-violation warnings.
func WithViolationLogger(f func(string, ...interface{})) LedgerOption {
	return func(l *Ledger) { l.warn = f }
}

// WithClock overrides the time source (tests).
func WithClock(f func() time.Time) LedgerOption { return func(l *Ledger) { l.clock = f } }

// SetSigner installs the signing key (called once the host identity exists).
func (l *Ledger) SetSigner(s Signer) {
	l.Lock()
	l.signer = s
	l.Unlock()
}

// SetOwnership configures the merge mode/registry/ttl at runtime (called during
// node startup before the message hub is running).
func (l *Ledger) SetOwnership(mode OwnershipMode, r Registry, ttl time.Duration) {
	l.Lock()
	l.mode, l.registry, l.ttl = mode, r, ttl
	l.Unlock()
}

// New returns a new ledger which writes to the writer
func New(w io.Writer, s Store, opts ...LedgerOption) *Ledger {
	c := &Ledger{channel: w, blockchain: s, clock: time.Now, warn: log.Printf}
	for _, o := range opts {
		o(c)
	}
	if c.clock == nil {
		c.clock = time.Now
	}
	if c.warn == nil {
		c.warn = log.Printf
	}
	if s.Len() == 0 {
		c.newGenesis()
	}
	return c
}

func (l *Ledger) newGenesis() {
	t := l.clock()
	genesisBlock := Block{}
	genesisBlock = Block{0, t.String(), map[string]map[string]SignedData{}, genesisBlock.Checksum(), ""}
	l.blockchain.Add(genesisBlock)
}

// GetKey retrieve the current key from the blockchain
func (l *Ledger) GetKey(b, s string) (value Data, exists bool) {
	l.Lock()
	defer l.Unlock()

	if l.blockchain.Len() > 0 {
		last := l.blockchain.Last()
		bkt, ok := last.Storage[b]
		if !ok {
			return
		}
		e, ok := bkt[s]
		if !ok || e.Deleted {
			return
		}
		return e.Value, true
	}
	return
}

// Exists returns true if there is one element with a matching value
func (l *Ledger) Exists(b string, f func(Data) bool) (exists bool) {
	l.Lock()
	defer l.Unlock()
	if l.blockchain.Len() > 0 {
		for _, bv := range l.blockchain.Last().Storage[b] {
			if bv.Deleted {
				continue
			}
			if f(bv.Value) {
				exists = true
				return
			}
		}
	}

	return
}

// CurrentData returns the current ledger data (locking). Tombstoned entries are
// hidden and only the inner Value is exposed, so existing readers are unchanged.
func (l *Ledger) CurrentData() map[string]map[string]Data {
	l.Lock()
	defer l.Unlock()

	out := map[string]map[string]Data{}
	for b, kv := range l.blockchain.Last().Storage {
		// Omit buckets with no live keys so a fully-tombstoned bucket disappears,
		// matching the legacy DeleteBucket semantics (the bucket goes away).
		if p := projectValues(kv); len(p) > 0 {
			out[b] = p
		}
	}
	return out
}

// CurrentStorage returns a deep copy of the raw signed storage (locking). Used
// by the reaper, which needs owner/version metadata.
func (l *Ledger) CurrentStorage() map[string]map[string]SignedData {
	l.Lock()
	defer l.Unlock()
	return copyStorage(l.blockchain.Last().Storage)
}

// LastBlock returns the last block in the blockchain
func (l *Ledger) LastBlock() Block {
	l.Lock()
	defer l.Unlock()
	return l.blockchain.Last()
}

func copyStorage(s map[string]map[string]SignedData) map[string]map[string]SignedData {
	out := map[string]map[string]SignedData{}
	for b, kv := range s {
		nb := make(map[string]SignedData, len(kv))
		for k, v := range kv {
			nb[k] = v
		}
		out[b] = nb
	}
	return out
}

// sameEntry reports whether two entries are byte-identical (the common case for
// re-broadcast/relay), so the merge can skip them without churn or warnings.
func sameEntry(a, b SignedData) bool {
	return a.Owner == b.Owner &&
		a.Version == b.Version &&
		a.UpdatedAt == b.UpdatedAt &&
		a.Deleted == b.Deleted &&
		a.Value == b.Value &&
		bytes.Equal(a.Sig, b.Sig)
}

// versionAfter returns the next version for a write. It is monotonic per key
// (prev+1) but also floored to the wall clock, so an owner that restarts with a
// fresh ledger (version counter reset) still out-versions any stale entry or
// tombstone other peers retained, rather than being rejected as a rollback.
func versionAfter(prev uint64, now time.Time) uint64 {
	v := prev + 1
	if n := uint64(now.UnixNano()); n > v {
		return n
	}
	return v
}

// projectValues exposes a bucket's live (non-tombstoned) values.
func projectValues(kv map[string]SignedData) map[string]Data {
	out := map[string]Data{}
	for k, v := range kv {
		if v.Deleted {
			continue
		}
		out[k] = v.Value
	}
	return out
}

// String returns the blockchain as string
func (l *Ledger) String() string {
	bytes, _ := json.MarshalIndent(l.blockchain, "", "  ")
	return string(bytes)
}

// Index returns last known blockchain index
func (l *Ledger) Index() int {
	return l.blockchain.Len()
}
