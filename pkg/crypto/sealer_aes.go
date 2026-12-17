// Copyright © 2021-2022 Ettore Di Giacinto <mudler@mocaccino.org>
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, see <http://www.gnu.org/licenses/>.

package crypto

import (
	"crypto/hkdf"
	"crypto/sha256"
)

// sealKeyInfo domains-separates the seal key from any other value that might
// be derived from the same network secret: HKDF output is bound to this
// exact label, so a key derived here cannot be reproduced (or guessed) by
// any other derivation of the same input.
const sealKeyInfo = "edgevpn/message-seal/aes-256-gcm/v1"

// deriveSealKey expands the seal secret into a uniform 32-byte AES-256 key
// with HKDF-SHA256.
//
// The key material is the raw TOTP value of the network exchange key, which
// is high-entropy but not uniformly distributed, so it must be run through
// a KDF before use as a symmetric key. The previous derivation copied an MD5
// hex digest of the secret byte-by-byte into the key: MD5 truncated the
// input to at most 128 bits of entropy, and each key byte was one of only
// 16 ASCII values (4 bits), so the nominal AES-256 key carried at most 128
// bits — and was fully reproducible from the digest.
func deriveSealKey(secret string) (*[32]byte, error) {
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, sealKeyInfo, 32)
	if err != nil {
		return nil, err
	}
	enckey := [32]byte{}
	copy(enckey[:], key)
	return &enckey, nil
}

type AESSealer struct{}

func (*AESSealer) Seal(message, key string) (encoded string, err error) {
	enckey, err := deriveSealKey(key)
	if err != nil {
		return "", err
	}
	return AESEncrypt(message, enckey)
}

func (*AESSealer) Unseal(message, key string) (decoded string, err error) {
	enckey, err := deriveSealKey(key)
	if err != nil {
		return "", err
	}
	return AESDecrypt(message, enckey)
}
