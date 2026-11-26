// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"testing"
	"time"

	dtlsconfig "github.com/pion/dtls/v4/internal/config"
	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	cryptosuite "github.com/pion/dtls/v4/pkg/crypto/ciphersuite"
	"github.com/stretchr/testify/require"
)

func TestSessionTicketRejection(t *testing.T) {
	now := time.Now()
	const serverName = "example.com"
	ticket := func(createdAt time.Time) *SessionTicket {
		return &SessionTicket{
			CipherSuite: cryptosuite.TLS_AES_128_GCM_SHA256,
			CreatedAt:   createdAt,
			Lifetime:    60,
			ServerName:  serverName,
		}
	}
	secret := make([]byte, 32)

	t.Run("expired", func(t *testing.T) {
		session := Session{ID: []byte("ticket"), Secret: secret, Ticket: ticket(now.Add(-time.Minute)), Version: SessionVersion1}
		_, err := session.ticketPSK(serverName, now)
		require.ErrorIs(t, err, dtlserrors.ErrSessionTicketExpired)
	})

	t.Run("legacy unbound is accepted", func(t *testing.T) {
		session := Session{ID: []byte("ticket"), Secret: secret, Ticket: ticket(now), Version: SessionVersion1}
		psk, err := session.ticketPSK(serverName, now)
		require.NoError(t, err)
		require.NoError(t, sessionTicketBindingError(&dtlsconfig.HandshakeConfig{}, session, psk, []byte("client")))
	})

	t.Run("legacy unbound is rejected when required", func(t *testing.T) {
		session := Session{ID: []byte("ticket"), Secret: secret, Ticket: ticket(now), Version: SessionVersion1}
		psk, err := session.ticketPSK(serverName, now)
		require.NoError(t, err)
		err = sessionTicketBindingError(&dtlsconfig.HandshakeConfig{RequireTicketBinding: true}, session, psk, []byte("client"))
		require.ErrorIs(t, err, dtlserrors.ErrSessionTicketBindingRequired)
	})

	t.Run("bound ticket must match the presenting client", func(t *testing.T) {
		identity := []byte("client-a")
		binding := ClientBindingDigest(identity)
		session := Session{
			ID: []byte("ticket"), Secret: secret, Version: SessionVersion2,
			Ticket: &SessionTicket{
				CipherSuite:   cryptosuite.TLS_AES_128_GCM_SHA256,
				CreatedAt:     now,
				Lifetime:      60,
				ServerName:    serverName,
				ClientBinding: binding[:],
			},
		}
		psk, err := session.ticketPSK(serverName, now)
		require.NoError(t, err)
		require.NoError(t, sessionTicketBindingError(&dtlsconfig.HandshakeConfig{}, session, psk, identity))
		err = sessionTicketBindingError(&dtlsconfig.HandshakeConfig{}, session, psk, []byte("client-b"))
		require.ErrorIs(t, err, dtlserrors.ErrSessionTicketBindingMismatch)
	})

	t.Run("transport MTU is bound", func(t *testing.T) {
		identity := []byte("client")
		binding := ClientBindingDigest(identity)
		transport := TransportBindingDigest(identity, 1200)
		session := Session{
			ID: []byte("ticket"), Secret: secret, Version: SessionVersion2,
			Ticket: &SessionTicket{
				CipherSuite:      cryptosuite.TLS_AES_128_GCM_SHA256,
				CreatedAt:        now,
				Lifetime:         60,
				ServerName:       serverName,
				ClientBinding:    binding[:],
				TransportBinding: transport[:],
			},
		}
		psk, err := session.ticketPSK(serverName, now)
		require.NoError(t, err)
		require.NoError(t, sessionTicketBindingError(&dtlsconfig.HandshakeConfig{MTU: 1200}, session, psk, identity))
		err = sessionTicketBindingError(&dtlsconfig.HandshakeConfig{MTU: 1300}, session, psk, identity)
		require.ErrorIs(t, err, dtlserrors.ErrSessionTicketBindingMismatch)
	})
}

func TestClientBindingDigestIsStable(t *testing.T) {
	identity := []byte("198.51.100.10:5555")
	first := ClientBindingDigest(identity)
	second := ClientBindingDigest([]byte("198.51.100.10:5555"))
	require.Equal(t, first, second)
	require.NotEqual(t, first, ClientBindingDigest([]byte("198.51.100.11:5555")))
}
