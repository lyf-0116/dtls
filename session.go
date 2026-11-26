// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"time"

	"github.com/pion/dtls/v4/internal/ciphersuite"
	dtlsconfig "github.com/pion/dtls/v4/internal/config"
	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	dtlsstate "github.com/pion/dtls/v4/internal/state"
	"github.com/pion/dtls/v4/internal/util"
	cryptosuite "github.com/pion/dtls/v4/pkg/crypto/ciphersuite"
	"github.com/pion/dtls/v4/pkg/protocol"
)

// Session entry format versions stored in Session.Version.
const (
	// SessionVersion1 entries predate client-identity binding. Their tickets
	// carry no binding digest and remain eligible for resumption.
	SessionVersion1 uint8 = 1
	// SessionVersion2 entries bind a ticket to the client identity that
	// authenticated the original handshake through SessionTicket.ClientBinding.
	SessionVersion2 uint8 = 2
)

// SessionTicket contains the metadata needed to use a DTLS 1.3 ticket.
type SessionTicket = dtlsstate.SessionTicket

// Session store data needed in resumption.
type Session struct {
	// ID stores a DTLS 1.2 session ID or a DTLS 1.3 ticket identity.
	ID []byte
	// Secret stores a DTLS 1.2 master secret or a DTLS 1.3 resumption PSK.
	Secret []byte //nolint:gosec // Session stores intentionally retain the resumption secret.
	// Ticket is non-nil for DTLS 1.3 sessions.
	Ticket *SessionTicket
	// Version identifies entries with authentication and negotiation metadata.
	// Version 1 entries predate ticket binding; Version 2 entries carry the
	// client-identity and transport binding in Ticket. Version 0 entries
	// require a full handshake.
	Version uint8
	// IsClient binds the session to the endpoint role that authenticated it.
	IsClient bool
	// The following fields retain negotiation and authentication state.
	CipherSuiteID        cryptosuite.ID
	ExtendedMasterSecret bool
	PeerCertificates     [][]byte
	IdentityHint         []byte // Original PSK identity, including for DTLS 1.3 tickets.
	PSKHash              [sha256.Size]byte
}

// ClientBindingDigest returns the digest of a client identity bound to a
// ticket. The same identity bytes always produce the same digest, so issuers
// and verifiers can compare tickets across processes and stores.
func ClientBindingDigest(identity []byte) [sha256.Size]byte {
	return dtlsstate.ClientBindingDigest(identity)
}

// TransportBindingDigest binds a client identity to the transport MTU captured
// when a ticket was issued.
func TransportBindingDigest(identity []byte, mtu int) [sha256.Size]byte {
	return dtlsstate.TransportBindingDigest(identity, mtu)
}

// ticketPSK looks up a ticket PSK, ignoring sessions from other protocol
// versions or names. Expired tickets return ErrSessionTicketExpired so callers
// can distinguish lifetime-based rejection from other cache misses.
func (s Session) ticketPSK(serverName string, now time.Time) (*dtlsstate.PSK, error) {
	ticket := s.Ticket
	if ticket == nil || ticket.ServerName != serverName || len(s.ID) == 0 {
		return nil, nil //nolint:nilnil // Ineligible cached tickets are cache misses.
	}
	age := now.Sub(ticket.CreatedAt)
	if !validSessionTicketAge(age, ticket.Lifetime) {
		return nil, dtlserrors.ErrSessionTicketExpired
	}
	suite := ciphersuite.ForID(ticket.CipherSuite)
	if suite == nil || !suite.Capabilities().SupportsVersion(protocol.Version1_3) || len(s.Secret) != suite.HashFunc()().Size() {
		return nil, nil //nolint:nilnil // An incompatible cached ticket is a cache miss.
	}
	hashID := crypto.SHA256
	if suite.HashFunc()().Size() == crypto.SHA384.Size() {
		hashID = crypto.SHA384
	}

	return &dtlsstate.PSK{
		Ticket: &SessionTicket{
			CipherSuite: ticket.CipherSuite, Lifetime: ticket.Lifetime, AgeAdd: ticket.AgeAdd,
			CreatedAt: ticket.CreatedAt, MaxEarlyDataSize: ticket.MaxEarlyDataSize, NegotiatedProtocol: ticket.NegotiatedProtocol,
		},
		Identity: bytes.Clone(s.ID), Secret: bytes.Clone(s.Secret), Hash: hashID,
		IdentityHint: bytes.Clone(s.IdentityHint),
		//nolint:gosec // Age is bounded to seven days, addition wraps modulo 2^32 https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.11.1
		ObfuscatedTicketAge: uint32(age.Milliseconds()) + ticket.AgeAdd,
		PeerCertificates:    util.CloneByteSlices(ticket.PeerCertificates),
		ClientBinding:       bytes.Clone(ticket.ClientBinding),
		TransportBinding:    bytes.Clone(ticket.TransportBinding),
	}, nil
}

func validSessionTicketAge(age time.Duration, lifetime uint32) bool {
	const maxLifetime = 7 * 24 * 60 * 60

	return age >= 0 && lifetime > 0 && lifetime <= maxLifetime && age < time.Duration(lifetime)*time.Second
}

// sessionTicketBindingError enforces the client-identity and transport binding
// at the store boundary. Version 1 entries predate binding and remain usable
// unless the configured policy explicitly rejects unbound tickets.
func sessionTicketBindingError(cfg *dtlsconfig.HandshakeConfig, session Session, psk *dtlsstate.PSK, clientIdentity []byte) error {
	if session.Version < SessionVersion2 || len(psk.ClientBinding) == 0 {
		if cfg.RequireTicketBinding {
			return dtlserrors.ErrSessionTicketBindingRequired
		}

		return nil
	}

	digest := ClientBindingDigest(clientIdentity)
	if len(clientIdentity) == 0 || !bytes.Equal(psk.ClientBinding, digest[:]) {
		return dtlserrors.ErrSessionTicketBindingMismatch
	}
	if len(psk.TransportBinding) != 0 {
		transport := TransportBindingDigest(clientIdentity, cfg.MTU)
		if !bytes.Equal(psk.TransportBinding, transport[:]) {
			return dtlserrors.ErrSessionTicketBindingMismatch
		}
	}

	return nil
}

// SessionStore defines methods needed for session resumption.
// Stores must preserve every Session field, including authentication metadata.
// Entries containing only an ID and Secret require a full handshake.
type SessionStore interface {
	// Set save a session.
	// For client, use server name as key.
	// For server, use session id.
	Set(key []byte, s Session) error
	// Get fetch a session.
	Get(key []byte) (Session, error)
	// Del clean saved session.
	Del(key []byte) error
}

// EarlyDataSessionStore optionally supports replay-protected early data.
// Claim atomically marks a ticket used for early data, returning true only once.
// Claims must be shared across all servers using the tickets and retained until
// expiresAt, even if the session is updated or deleted. Claim preserves the
// session for ordinary resumption. Errors reject early data, not resumption.
type EarlyDataSessionStore interface {
	SessionStore
	Claim(ticket []byte, expiresAt time.Time) (bool, error)
}
