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

package blockchain

import (
	"bytes"
	"strings"
	"testing"
)

// The wire codec roundtrips a block.
func TestBlockCodecRoundtrip(t *testing.T) {
	block := []byte(`{"index":1,"storage":{"nodes":{"a":"b"}}}`)

	wire, err := compressBlock(block)
	if err != nil {
		t.Fatalf("compressBlock: %v", err)
	}
	if bytes.Equal(wire, block) {
		t.Fatal("payload was not compressed")
	}
	if !bytes.HasPrefix(wire, []byte{0x28, 0xb5, 0x2f, 0xfd}) {
		t.Fatalf("payload is not a zstd frame: % x", wire[:4])
	}

	got, err := decompressBlock(wire)
	if err != nil {
		t.Fatalf("decompressBlock: %v", err)
	}
	if !bytes.Equal(got, block) {
		t.Fatalf("roundtrip mismatch: %q", got)
	}

	// The shared encoder and decoder must survive reuse.
	wire2, err := compressBlock(block)
	if err != nil {
		t.Fatalf("second compressBlock: %v", err)
	}
	got2, err := decompressBlock(wire2)
	if err != nil {
		t.Fatalf("second decompressBlock: %v", err)
	}
	if !bytes.Equal(got2, block) {
		t.Fatal("second roundtrip mismatch")
	}
}

// Garbage on the wire is rejected, not fatal.
func TestBlockCodecRejectsGarbage(t *testing.T) {
	if _, err := decompressBlock([]byte("not a zstd frame")); err == nil {
		t.Fatal("garbage input accepted")
	}
	if _, err := decompressBlock(nil); err == nil {
		t.Fatal("empty input accepted")
	}
}

// A block that would decompress beyond maxDecodedBlock is rejected, so a
// hostile peer cannot use a tiny compressed payload to make the node
// allocate without bound.
func TestBlockCodecRejectsDecompressionBomb(t *testing.T) {
	if maxDecodedBlock > 512<<20 {
		t.Fatalf("bomb test assumes a manageable cap, got %d", maxDecodedBlock)
	}
	// One block plus a margin over the cap. Zeros compress to almost
	// nothing, so the wire payload stays tiny while the decoded size
	// would exceed the cap.
	bomb := bytes.Repeat([]byte{0}, maxDecodedBlock+(16<<20))

	wire, err := compressBlock(bomb)
	if err != nil {
		t.Fatalf("compressBlock: %v", err)
	}
	if len(wire) > 1<<20 {
		t.Fatalf("bomb fixture is not tiny on the wire: %d bytes", len(wire))
	}

	got, err := decompressBlock(wire)
	if err == nil {
		t.Fatalf("bomb accepted, decoded %d bytes", len(got))
	}
	if !strings.Contains(err.Error(), "exceed") && !strings.Contains(err.Error(), "too big") {
		t.Logf("note: rejection reason: %v", err)
	}
}
