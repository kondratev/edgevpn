/*
Copyright © 2021-2022 Ettore Di Giacinto <mudler@mocaccino.org>
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at
    http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// The ledger wire codec: blocks are JSON, zstd-compressed on the wire. The
// encoder and decoder are created once and reused for every message. The
// previous gzip codec constructed a new writer and reader per message, which
// allocated megabytes of compressor state per broadcast and per received
// message — pure churn at idle.
//
// There is no gzip fallback on decode: cross-version gossip is already
// impossible, because the message hub seals payloads with a key derived per
// release line, so a peer that could still speak gzip could not be unsealed
// anyway.
//
// The decoder caps how much a single received block may decompress to, so a
// malicious peer cannot use a small compressed block to make the node
// allocate without bound (a decompression bomb). The gzip reader had no
// such limit.

package blockchain

import (
	"errors"

	"github.com/klauspost/compress/zstd"
	"sync"
)

// maxDecodedBlock is the most memory a single received block may occupy after
// decompression. A block is the whole ledger as JSON; this leaves room for
// networks orders of magnitude larger than any deployment we know of, while
// still bounding what a hostile peer can make us allocate.
const maxDecodedBlock = 256 << 20 // 256 MiB

var (
	blockEnc struct {
		once sync.Once
		z    *zstd.Encoder
		err  error
	}
	blockDec struct {
		once sync.Once
		z    *zstd.Decoder
		err  error
	}
)

// blockEncoder returns the shared encoder, creating it on first use.
func getBlockEncoder() (*zstd.Encoder, error) {
	blockEnc.once.Do(func() {
		// SpeedFastest still compresses the JSON blocks by an order of
		// magnitude at a small fraction of gzip's CPU cost. A single
		// encoder slot: blocks are compressed rarely, and the library
		// queues concurrent callers instead of allocating more state.
		blockEnc.z, blockEnc.err = zstd.NewWriter(nil,
			zstd.WithEncoderLevel(zstd.SpeedFastest),
			zstd.WithEncoderConcurrency(1))
	})
	return blockEnc.z, blockEnc.err
}

// getBlockDecoder returns the shared decoder, creating it on first use.
func getBlockDecoder() (*zstd.Decoder, error) {
	blockDec.once.Do(func() {
		// One decoder slot on the calling goroutine: no worker pool for
		// what are small, infrequent messages.
		blockDec.z, blockDec.err = zstd.NewReader(nil,
			zstd.WithDecoderMaxMemory(maxDecodedBlock),
			zstd.WithDecoderConcurrency(1))
	})
	return blockDec.z, blockDec.err
}

// compressBlock compresses a marshaled block for the wire.
func compressBlock(b []byte) ([]byte, error) {
	e, err := getBlockEncoder()
	if err != nil {
		return nil, err
	}
	return e.EncodeAll(b, nil), nil
}

// decompressBlock unpacks a marshaled block received from the wire. Input
// from peers is untrusted: the decoder rejects anything that would expand
// beyond maxDecodedBlock.
func decompressBlock(b []byte) ([]byte, error) {
	if len(b) == 0 {
		// No legitimate block is empty; zstd would happily decode
		// nothing into nothing.
		return nil, errors.New("empty block payload")
	}
	d, err := getBlockDecoder()
	if err != nil {
		return nil, err
	}
	return d.DecodeAll(b, nil)
}
