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

// Local writes: the commit machinery that turns a mutation of the current
// storage into a new block (and a broadcast), and the Add/Delete operations
// built on top of it.

package blockchain

import (
	"encoding/json"
	"time"
)

// makeEntry builds the SignedData to store for a write. Without a signer it
// produces a legacy unsigned/unversioned entry (so the wire format is unchanged
// for default networks). With a signer it bumps the version and re-signs only
// when the value actually changes (keeping re-announce idempotent).
//
// Signing errors are returned, never swallowed: an unsigned entry would be
// rejected by every enforcing peer while being accepted locally, silently
// diverging the ledgers, so callers skip the write instead.
func (l *Ledger) makeEntry(bucket, key string, value Data, prev SignedData, now time.Time) (SignedData, error) {
	if l.signer == nil {
		return SignedData{Value: value}, nil
	}
	if prev.Owner == l.signer.ID() && !prev.Deleted && prev.Value == value && prev.Sig != nil {
		return prev, nil
	}
	d := SignedData{Value: value, Version: versionAfter(prev.Version, now), UpdatedAt: now.Unix(), Owner: l.signer.ID()}
	sig, err := l.signer.Sign(canonical(bucket, key, d))
	if err != nil {
		return SignedData{}, err
	}
	d.Sig = sig
	return d, nil
}

func (l *Ledger) makeTombstone(bucket, key string, prev SignedData, now time.Time) (SignedData, error) {
	d := SignedData{Owner: l.signer.ID(), Version: versionAfter(prev.Version, now), UpdatedAt: now.Unix(), Deleted: true}
	sig, err := l.signer.Sign(canonical(bucket, key, d))
	if err != nil {
		return SignedData{}, err
	}
	d.Sig = sig
	return d, nil
}

// Add data to the blockchain
func (l *Ledger) Add(b string, s map[string]interface{}) {
	l.commit(true, func(cur map[string]map[string]SignedData) bool {
		now := l.clock()
		if cur[b] == nil {
			cur[b] = make(map[string]SignedData)
		}
		changed := false
		for key, val := range s {
			dat, err := json.Marshal(val)
			if err != nil {
				l.warn("cannot serialize %s/%s, not storing it: %s", b, key, err)
				continue
			}
			ne, err := l.makeEntry(b, key, Data(string(dat)), cur[b][key], now)
			if err != nil {
				l.warn("cannot sign %s/%s, not storing it: %s", b, key, err)
				continue
			}
			if prev, ok := cur[b][key]; !ok || !sameEntry(prev, ne) {
				cur[b][key] = ne
				changed = true
			}
		}
		return changed
	})
}

// Delete data from the ledger. With a signer this writes a signed tombstone so
// the deletion survives gossip reconciliation; without one it removes the key
// (legacy behaviour).
func (l *Ledger) Delete(b string, k string) {
	l.commit(true, func(cur map[string]map[string]SignedData) bool {
		now := l.clock()
		if l.signer != nil {
			if bkt, ok := cur[b]; ok {
				if prev, ok := bkt[k]; ok && !prev.Deleted {
					ts, err := l.makeTombstone(b, k, prev, now)
					if err != nil {
						// Keep the entry: a tombstone we cannot sign would be
						// rejected by peers anyway, and silently dropping it
						// here would desynchronize the ledgers.
						l.warn("cannot sign tombstone for %s/%s, not deleting it: %s", b, k, err)
						return false
					}
					cur[b][k] = ts
					return true
				}
			}
			return false
		}
		if _, ok := cur[b][k]; ok {
			delete(cur[b], k)
			return true
		}
		return false
	})
}

// DeleteBucket deletes a bucket from the ledger.
func (l *Ledger) DeleteBucket(b string) {
	l.commit(true, func(cur map[string]map[string]SignedData) bool {
		now := l.clock()
		if l.signer != nil {
			changed := false
			for k, prev := range cur[b] {
				if !prev.Deleted {
					ts, err := l.makeTombstone(b, k, prev, now)
					if err != nil {
						l.warn("cannot sign tombstone for %s/%s, not deleting it: %s", b, k, err)
						continue
					}
					cur[b][k] = ts
					changed = true
				}
			}
			return changed
		}
		if _, ok := cur[b]; ok {
			delete(cur, b)
			return true
		}
		return false
	})
}

// commit runs mutate under the lock against a copy of the current storage and,
// iff mutate reports a change, installs the result as a new block. The whole
// read-modify-write is atomic (holding the lock across read, mutate and append),
// so concurrent writers — local Add, the network merge and the reaper — cannot
// clobber each other. The broadcast happens after the lock is released (writing
// to the message channel under the lock could deadlock against the hub
// consumer, which drives ledger.Update).
func (l *Ledger) commit(broadcast bool, mutate func(cur map[string]map[string]SignedData) bool) {
	l.Lock()
	cur := copyStorage(l.blockchain.Last().Storage)
	changed := mutate(cur)
	if changed {
		newBlock := l.blockchain.Last().NewBlock(cur)
		if newBlock.IsValid(l.blockchain.Last()) {
			l.blockchain.Add(newBlock)
		}
	}
	var payload []byte
	if broadcast && changed {
		b, err := json.Marshal(l.blockchain.Last())
		if err != nil {
			l.warn("cannot marshal the ledger for broadcast: %s", err)
		} else {
			payload, err = compressBlock(b)
			if err != nil {
				l.warn("cannot compress the ledger for broadcast: %s", err)
				payload = nil
			}
		}
	}
	l.Unlock()

	if payload != nil {
		l.channel.Write(payload)
	}
}
