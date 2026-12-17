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

// The authorized merge: how an incoming block is reconciled with the local
// state when ownership enforcement is on, enforcing the per-bucket ownership
// policy (see docs/content/en/docs/explanation/authenticated-ledger.md).

package blockchain

import (
	"time"

	"github.com/mudler/edgevpn/pkg/protocol"
)

// merge applies each entry of an incoming block into cur, enforcing the
// per-bucket ownership policy. Returns the merged storage and whether anything
// changed.
func (l *Ledger) merge(cur map[string]map[string]SignedData, incoming *Block, now time.Time) (map[string]map[string]SignedData, bool) {
	health := projectValues(cur[protocol.HealthCheckKey])
	changed := false

	for bucket, kv := range incoming.Storage {
		pol := l.registry.Policy(bucket)
		for key, in := range kv {
			if cur[bucket] == nil {
				cur[bucket] = map[string]SignedData{}
			}
			ex, ok := cur[bucket][key]

			// Idle networks re-broadcast the same block every sync interval, so a
			// byte-identical incoming entry is the common case: skip it silently
			// (no new block, no warning).
			if ok && sameEntry(ex, in) {
				continue
			}

			if !pol.Owned {
				// Open/legacy bucket: take the strictly higher version, else keep.
				if !ok || in.Version > ex.Version {
					cur[bucket][key] = in
					changed = true
				}
				continue
			}

			if reason := l.accept(bucket, key, in, ex, ok, pol, health, now); reason != "" {
				// Rejected by policy. In observe mode we log and accept anyway so
				// operators can see violations without breaking a live network.
				if l.mode == OwnershipObserve {
					l.warn("ownership violation (observe, accepting): %s/%s from %s: %s", bucket, key, in.Owner, reason)
					cur[bucket][key] = in
					changed = true
				} else {
					l.warn("ownership violation (rejected): %s/%s from %s: %s", bucket, key, in.Owner, reason)
					if reason == reasonForeignTombstone {
						if d, ok := l.reassert(bucket, key, ex, in, now); ok {
							cur[bucket][key] = d
							changed = true
						}
					}
				}
				continue
			}
			cur[bucket][key] = in
			changed = true
		}
	}
	return cur, changed
}

// accept decides whether an authenticated entry may overwrite the existing one.
// It returns "" to accept, or a short reason describing the rejection.
func (l *Ledger) accept(bucket, key string, in, ex SignedData, exists bool, pol BucketPolicy, health map[string]Data, now time.Time) string {
	// Signature must be valid and bound to the claimed owner.
	if err := Verify(bucket, key, in); err != nil {
		return "invalid signature"
	}

	if in.Deleted {
		// A tombstone may be authored by the current owner, or by anyone once
		// the current owner's lease has expired (the reaper). It must out-version
		// what it deletes.
		//
		// The owner is resolved through ownerOf for the same reason the overwrite
		// path below does it: a legacy unsigned entry names its owner only in its
		// value. Comparing the raw ex.Owner here would let the rightful owner
		// update such an entry but never delete it — and because Delete always
		// succeeds locally, its node and every peer would then disagree
		// permanently, with nothing logged on the node that issued the delete.
		if !exists {
			return "tombstone for unknown key"
		}
		if in.Owner != l.ownerOf(key, ex, pol) && !l.expired(bucket, key, ex, pol, health, now) {
			return reasonForeignTombstone
		}
		if in.Version <= ex.Version {
			return "stale tombstone"
		}
		return ""
	}

	// For buckets whose value declares an owner, it must match the signer. A
	// nil OwnerOf marks a self-owned bucket (e.g. dns): the value carries no
	// owner, so the signer is the owner and the key is claimed first-come.
	if pol.OwnerOf != nil && pol.OwnerOf(key, in.Value) != in.Owner {
		return "value owner does not match signer"
	}

	if !exists {
		return "" // first claim of a free key
	}

	// An existing tombstone is a cleared slot, not a live entry: any valid owner
	// (incl. the original owner returning after a reap) may re-claim it, subject
	// only to version monotonicity. Without this, a leader-authored tombstone
	// would lock the returning owner out until tombstone GC.
	if ex.Deleted {
		if in.Version <= ex.Version {
			return "stale re-claim over tombstone"
		}
		return ""
	}

	// A different owner may only take over an expired (or reclaimable-free) slot.
	if in.Owner != l.ownerOf(key, ex, pol) && !l.expired(bucket, key, ex, pol, health, now) {
		return "overwrite of a live entry owned by another peer"
	}

	if in.Version < ex.Version {
		return "rollback to an older version"
	}
	if in.Version == ex.Version {
		// Deterministic tie-break so every node converges on the same winner.
		if in.Owner > ex.Owner || (in.Owner == ex.Owner && string(in.Sig) > string(ex.Sig)) {
			return ""
		}
		return "lost deterministic tie-break"
	}
	return ""
}

// reasonForeignTombstone is the rejection of a validly signed tombstone that
// another peer wrote for a live entry it does not own.
const reasonForeignTombstone = "tombstone by non-owner of a live entry"

// reassert answers a rejected foreign tombstone in for an entry ex that this
// node owns: it re-signs ex with a version above the tombstone's, so every peer
// holding the tombstone accepts it as a re-claim. It reports false, leaving ex
// as it is, when ex is not this node's, or when the tombstone's version lies
// further in the future than the ownership TTL, which no clock skew between
// live peers explains and which would otherwise push ex to that version.
//
// Another peer writes such a tombstone when it reaps an owner whose heartbeats
// stopped reaching it. If the owner only rejected it, the two ledgers would
// disagree until tombstone GC: the reaper refuses the owner's entry as a stale
// re-claim, and the owner never writes a newer version because, in its own
// ledger, the entry is unchanged.
func (l *Ledger) reassert(bucket, key string, ex, in SignedData, now time.Time) (SignedData, bool) {
	pol := l.registry.Policy(bucket)
	if l.signer == nil || ex.Deleted || l.ownerOf(key, ex, pol) != l.signer.ID() || in.Owner == l.signer.ID() {
		return SignedData{}, false
	}
	if in.Version > uint64(now.Add(l.ttl).UnixNano()) {
		return SignedData{}, false
	}
	d := SignedData{Value: ex.Value, Version: versionAfter(max(ex.Version, in.Version), now), UpdatedAt: now.Unix(), Owner: l.signer.ID()}
	sig, err := l.signer.Sign(canonical(bucket, key, d))
	if err != nil {
		return SignedData{}, false
	}
	d.Sig = sig
	return d, true
}

// ownerOf returns the peer an existing entry belongs to.
//
// Normally that is the signed Owner field. A legacy entry written before
// ownership existed has no Owner and no signature, and can only be in storage
// because it was loaded from a persisted ledger (--ledger-state) written under
// off/observe — the merge never admits an unsigned entry into an owned bucket
// under enforcement. Such an entry carries no signed claim, so we fall back to
// the owner its value declares.
//
// Without this fallback the entry named an owner of "" that matched nobody,
// while still counting as live, so it could never be replaced — not even by the
// peer it named. That peer was permanently locked out of its own key.
//
// This is deliberately not "treat it as unclaimed": resolving the implied owner
// keeps a legacy entry exactly as defensible as a signed one. Another peer must
// still wait for the implied owner's lease to expire, so nothing that was
// protected before becomes claimable now. Buckets with a nil OwnerOf (dns) have
// no implied owner and keep their existing first-claim-after-expiry behaviour.
func (l *Ledger) ownerOf(key string, ex SignedData, pol BucketPolicy) string {
	if ex.Owner != "" || pol.OwnerOf == nil {
		return ex.Owner
	}
	return pol.OwnerOf(key, ex.Value)
}

// expired reports whether the existing entry is past its lease and may be taken
// over by another owner.
func (l *Ledger) expired(bucket, key string, ex SignedData, pol BucketPolicy, health map[string]Data, now time.Time) bool {
	switch pol.Expiry {
	case Absolute:
		return time.Unix(ex.UpdatedAt, 0).Add(pol.TTL).Before(now)
	case Liveness:
		return !IsLive(health, l.ownerOf(key, ex, pol), l.ttl, now)
	default:
		return false
	}
}
