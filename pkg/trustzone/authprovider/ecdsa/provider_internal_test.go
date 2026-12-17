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

package ecdsa

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/ipfs/go-log"

	"github.com/mudler/edgevpn/pkg/blockchain"
	"github.com/mudler/edgevpn/pkg/hub"
	"github.com/mudler/edgevpn/pkg/logger"
)

// signedChallenge returns a message whose text is the challenge bound to
// peerID and window, carrying a signature over exactly that text.
func signedChallenge(t *testing.T, priv string, peerID string, window int64) *hub.Message {
	t.Helper()
	text := challengeString(peerID, window)
	sig, err := sign([]byte(priv), bytes.NewBufferString(text))
	if err != nil {
		t.Fatalf("signing the challenge: %v", err)
	}
	m := hub.NewMessage(text)
	m.SenderID = peerID
	m.Annotations = map[string]interface{}{"sigs": string(sig)}
	return m
}

func authProvider(t *testing.T, priv, pub string) (*ECDSA521, map[string]blockchain.Data) {
	t.Helper()
	p, err := ECDSA521Provider(logger.New(log.LevelFatal), priv)
	if err != nil {
		t.Fatalf("creating the provider: %v", err)
	}
	// The ledger stores values as their JSON encoding; the provider unmarshals
	// them back into strings before use.
	encoded, err := json.Marshal(pub)
	if err != nil {
		t.Fatalf("encoding the pubkey: %v", err)
	}
	tzdata := map[string]blockchain.Data{"ecdsa_1": blockchain.Data(string(encoded))}
	return p, tzdata
}

func TestAuthenticateAcceptsChallengeBoundToSender(t *testing.T) {
	priv, pub, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	p, tzdata := authProvider(t, string(priv), string(pub))
	const peer = "peer-1"

	// Current and previous window are accepted (clock-skew tolerance).
	for _, w := range []int64{challengeWindow(time.Now()), challengeWindow(time.Now()) - 1} {
		if !p.Authenticate(signedChallenge(t, string(priv), peer, w), nil, tzdata) {
			t.Errorf("challenge for window %d not accepted", w)
		}
	}
}

func TestAuthenticateRejectsUnboundAndStaleChallenges(t *testing.T) {
	priv, pub, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	p, tzdata := authProvider(t, string(priv), string(pub))
	now := time.Now()

	cases := []struct {
		name string
		m    *hub.Message
	}{
		{
			name: "the old constant challenge",
			m: func() *hub.Message {
				sig, err := sign([]byte(priv), bytes.NewBufferString("challenge"))
				if err != nil {
					t.Fatal(err)
				}
				m := hub.NewMessage("challenge")
				m.SenderID = "peer-1"
				m.Annotations = map[string]interface{}{"sigs": string(sig)}
				return m
			}(),
		},
		{
			name: "challenge bound to another peer",
			m:    signedChallenge(t, string(priv), "other-peer", challengeWindow(now)),
		},
		{
			name: "challenge from a window long past",
			m:    signedChallenge(t, string(priv), "peer-1", challengeWindow(now)-100),
		},
		{
			name: "challenge from a future window",
			m:    signedChallenge(t, string(priv), "peer-1", challengeWindow(now)+2),
		},
	}
	for _, tc := range cases {
		tc.m.SenderID = "peer-1"
		if p.Authenticate(tc.m, nil, tzdata) {
			t.Errorf("%s: accepted, want rejected", tc.name)
		}
	}
}

func TestAuthenticateRejectsWrongKey(t *testing.T) {
	priv, pub, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	p, tzdata := authProvider(t, string(priv), string(pub))
	otherPriv, _, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}

	// Correctly bound challenge, but signed by a key that is not in the
	// trustzone auth data.
	m := signedChallenge(t, string(otherPriv), "peer-1", challengeWindow(time.Now()))
	if p.Authenticate(m, nil, tzdata) {
		t.Error("challenge signed by an unknown key accepted, want rejected")
	}
}

func TestChallengeStringIsBound(t *testing.T) {
	a := challengeString("peer-1", 42)
	if a != "edgevpn-trustzone-challenge/v1:peer-1:42" {
		t.Errorf("challenge string %q has an unexpected format", a)
	}
	if challengeString("peer-1", 42) != challengeString("peer-1", 42) {
		t.Error("challenge string is not deterministic")
	}
	if challengeString("peer-1", 42) == challengeString("peer-2", 42) {
		t.Error("challenge string does not depend on the peer ID")
	}
	if challengeString("peer-1", 42) == challengeString("peer-1", 43) {
		t.Error("challenge string does not depend on the window")
	}
}
