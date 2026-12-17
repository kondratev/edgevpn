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

// The gossip wire: rebroadcasting the latest block to peers (Syncronizer) and
// ingesting a block received from a peer (Update). Payloads are JSON,
// gzip-compressed; confidentiality is provided by the node's message hub,
// which seals everything that goes over it.

package blockchain

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"time"

	"github.com/mudler/edgevpn/pkg/hub"
	"github.com/mudler/edgevpn/pkg/utils"

	"github.com/pkg/errors"
)

// Syncronizer starts a goroutine which
// writes the blockchain to the  periodically
func (l *Ledger) Syncronizer(ctx context.Context, t time.Duration) {
	go func() {
		t := utils.NewBackoffTicker(utils.BackoffMaxInterval(t))
		defer t.Stop()
		for {
			select {
			case <-t.C:
				l.Lock()

				b, err := json.Marshal(l.blockchain.Last())
				if err != nil {
					l.warn("cannot marshal the ledger for broadcast: %s", err)
					l.Unlock()
					continue
				}

				l.channel.Write(compress(b).Bytes())

				l.Unlock()
			case <-ctx.Done():
				return
			}
		}
	}()
}

func compress(b []byte) *bytes.Buffer {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write(b)
	gz.Close()
	return &buf
}

func deCompress(b []byte) (*bytes.Buffer, error) {
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	result, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}

	return bytes.NewBuffer(result), nil
}

// Update the blockchain from a message
func (l *Ledger) Update(f *Ledger, h *hub.Message, c chan *hub.Message) (err error) {
	block := &Block{}

	b, err := deCompress([]byte(h.Message))
	if err != nil {
		err = errors.Wrap(err, "failed decompressing")
		return
	}

	err = json.Unmarshal(b.Bytes(), block)
	if err != nil {
		err = errors.Wrap(err, "failed unmarshalling blockchain data")
		return
	}

	if l.mode == OwnershipOff {
		l.Lock()
		// Legacy path: adopt the incoming block when it is higher (height wins),
		// or — on an exact height tie — when its hash sorts higher. This is a
		// whole-block replace and is the behaviour when ownership enforcement is
		// disabled (the default), keeping existing networks unchanged.
		last := l.blockchain.Last()
		if block.Index > last.Index ||
			(block.Index == last.Index && block.Hash > last.Hash) {
			l.blockchain.Add(*block)
		}
		l.Unlock()
		return
	}

	// Enforced path: authenticated per-key merge, applied atomically. We do not
	// re-broadcast on adoption (the Syncronizer propagates state) to avoid gossip
	// amplification.
	l.commit(false, func(cur map[string]map[string]SignedData) bool {
		_, changed := l.merge(cur, block, l.clock())
		return changed
	})
	return
}
