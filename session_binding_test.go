// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"net"
	"sync"
	"testing"
	"time"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	cryptosuite "github.com/pion/dtls/v4/pkg/crypto/ciphersuite"
	"github.com/pion/dtls/v4/pkg/crypto/selfsign"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type ticketRecordingStore struct {
	mu       sync.Mutex
	sessions map[string]Session
	lookups  int
}

func (s *ticketRecordingStore) Set(key []byte, session Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions == nil {
		s.sessions = make(map[string]Session)
	}
	s.sessions[string(key)] = session

	return nil
}

func (s *ticketRecordingStore) Get(key []byte) (Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lookups++

	return s.sessions[string(key)], nil
}

func (s *ticketRecordingStore) Del(key []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, string(key))

	return nil
}

func (s *ticketRecordingStore) onlySession(t *testing.T) Session {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	require.Len(t, s.sessions, 1)
	for _, session := range s.sessions {
		return session
	}

	return Session{}
}

func (s *ticketRecordingStore) lookupCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.lookups
}

func (s *ticketRecordingStore) hasSessions() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.sessions) != 0
}

func (s *ticketRecordingStore) mutateOnlySession(mutate func(*Session)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, session := range s.sessions {
		mutate(&session)
		s.sessions[key] = session
	}
}

type fixedAddressPacketConn struct {
	*packetTestConn
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (c *fixedAddressPacketConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *fixedAddressPacketConn) RemoteAddr() net.Addr { return c.remoteAddr }

func handshakeAtAddresses(
	t *testing.T,
	clientAddr, serverAddr, serverPeerAddr net.Addr,
	clientOpts []ClientOption,
	serverOpts []ServerOption,
) (*Conn, *Conn) {
	t.Helper()
	ca, cb := packetPipe()
	ca.remoteAddr = serverAddr
	cb.remoteAddr = serverPeerAddr
	clientPacket := &fixedAddressPacketConn{packetTestConn: ca, localAddr: clientAddr, remoteAddr: serverAddr}
	serverPacket := &fixedAddressPacketConn{packetTestConn: cb, localAddr: serverAddr, remoteAddr: serverPeerAddr}

	type result struct {
		conn *Conn
		err  error
	}
	clientCh := make(chan result, 1)
	go func() {
		conn, err := Client(clientPacket, serverAddr, clientOpts...)
		if err == nil {
			err = conn.Handshake()
		}
		clientCh <- result{conn, err}
	}()
	server, err := Server(serverPacket, serverPeerAddr, serverOpts...)
	if err == nil {
		err = server.Handshake()
	}
	client := <-clientCh
	require.NoError(t, client.err)
	require.NoError(t, err)
	require.NotNil(t, client.conn)
	require.NotNil(t, server)

	return client.conn, server
}

func TestSessionTicketBindingAcrossHandshakes(t *testing.T) {
	certificate, err := selfsign.GenerateSelfSigned()
	require.NoError(t, err)
	clientAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 5555}
	serverAddr := &net.UDPAddr{IP: net.ParseIP("203.0.113.20"), Port: 4444}
	clientStore, serverStore := &ticketRecordingStore{}, &ticketRecordingStore{}
	clientOpts := []ClientOption{
		WithInsecureSkipVerify(true),
		WithMinVersion(protocol.Version1_3),
		WithMaxVersion(protocol.Version1_3),
		WithCipherSuites(cryptosuite.TLS_AES_128_GCM_SHA256),
		WithSessionStore(clientStore),
	}
	serverOpts := []ServerOption{
		WithCertificates(certificate),
		WithMinVersion(protocol.Version1_3),
		WithMaxVersion(protocol.Version1_3),
		WithCipherSuites(cryptosuite.TLS_AES_128_GCM_SHA256),
		WithSessionStore(serverStore),
	}

	client, server := handshakeAtAddresses(t, clientAddr, serverAddr, clientAddr, clientOpts, serverOpts)
	exchangeResumeData(t, client, server)
	require.Eventually(t, func() bool {
		return clientStore.hasSessions() && serverStore.hasSessions()
	}, time.Second, 10*time.Millisecond)
	require.NoError(t, client.Close())
	require.NoError(t, server.Close())
	clientTicket := clientStore.onlySession(t)
	serverTicket := serverStore.onlySession(t)
	assert.Equal(t, SessionVersion2, clientTicket.Version)
	assert.Equal(t, SessionVersion2, serverTicket.Version)
	assert.NotEmpty(t, clientTicket.Ticket.ClientBinding)
	assert.NotEmpty(t, serverTicket.Ticket.ClientBinding)

	serverLookups := serverStore.lookupCount()
	resumedClient, resumedServer := handshakeAtAddresses(t, clientAddr, serverAddr, clientAddr, clientOpts, serverOpts)
	t.Cleanup(func() { _ = resumedClient.Close() })
	t.Cleanup(func() { _ = resumedServer.Close() })
	assert.Greater(t, serverStore.lookupCount(), serverLookups, "resumption must offer the cached ticket")
}

func TestSessionTicketBindingRejectsChangedPeer(t *testing.T) {
	certificate, err := selfsign.GenerateSelfSigned()
	require.NoError(t, err)
	clientAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 5555}
	serverAddr := &net.UDPAddr{IP: net.ParseIP("203.0.113.20"), Port: 4444}
	clientStore, serverStore := &ticketRecordingStore{}, &ticketRecordingStore{}
	rejections := make(chan TicketRejectionReason, 1)
	clientOpts := []ClientOption{
		WithInsecureSkipVerify(true),
		WithMinVersion(protocol.Version1_3),
		WithMaxVersion(protocol.Version1_3),
		WithCipherSuites(cryptosuite.TLS_AES_128_GCM_SHA256),
		WithSessionStore(clientStore),
	}
	serverOpts := []ServerOption{
		WithCertificates(certificate),
		WithMinVersion(protocol.Version1_3),
		WithMaxVersion(protocol.Version1_3),
		WithCipherSuites(cryptosuite.TLS_AES_128_GCM_SHA256),
		WithSessionStore(serverStore, WithRequireTicketBinding(), WithOnTicketRejected(func(reason TicketRejectionReason, err error) {
			assert.ErrorIs(t, err, dtlserrors.ErrSessionTicketBindingMismatch)
			select {
			case rejections <- reason:
			default:
			}
		})),
	}

	client, server := handshakeAtAddresses(t, clientAddr, serverAddr, clientAddr, clientOpts, serverOpts)
	exchangeResumeData(t, client, server)
	require.Eventually(t, func() bool {
		return clientStore.hasSessions() && serverStore.hasSessions()
	}, time.Second, 10*time.Millisecond)
	require.NoError(t, client.Close())
	require.NoError(t, server.Close())

	serverLookups := serverStore.lookupCount()
	changedAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.99"), Port: 6666}
	resumedClient, resumedServer := handshakeAtAddresses(t, clientAddr, serverAddr, changedAddr, clientOpts, serverOpts)
	t.Cleanup(func() { _ = resumedClient.Close() })
	t.Cleanup(func() { _ = resumedServer.Close() })
	assert.Greater(t, serverStore.lookupCount(), serverLookups)
	select {
	case reason := <-rejections:
		assert.Equal(t, TicketRejectedBindingMismatch, reason)
	case <-time.After(time.Second):
		require.FailNow(t, "binding mismatch was not reported")
	}
}

func TestSessionTicketBindingRejectsChangedMTU(t *testing.T) {
	certificate, err := selfsign.GenerateSelfSigned()
	require.NoError(t, err)
	clientAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 5555}
	serverAddr := &net.UDPAddr{IP: net.ParseIP("203.0.113.20"), Port: 4444}
	clientStore, serverStore := &ticketRecordingStore{}, &ticketRecordingStore{}
	rejections := make(chan TicketRejectionReason, 1)
	clientOpts := []ClientOption{
		WithInsecureSkipVerify(true),
		WithMinVersion(protocol.Version1_3),
		WithMaxVersion(protocol.Version1_3),
		WithCipherSuites(cryptosuite.TLS_AES_128_GCM_SHA256),
		WithSessionStore(clientStore),
	}
	serverOpts := func(mtu int) []ServerOption {
		return []ServerOption{
			WithCertificates(certificate),
			WithMTU(mtu),
			WithMinVersion(protocol.Version1_3),
			WithMaxVersion(protocol.Version1_3),
			WithCipherSuites(cryptosuite.TLS_AES_128_GCM_SHA256),
			WithSessionStore(serverStore, WithOnTicketRejected(func(reason TicketRejectionReason, _ error) {
				select {
				case rejections <- reason:
				default:
				}
			})),
		}
	}

	client, server := handshakeAtAddresses(t, clientAddr, serverAddr, clientAddr, clientOpts, serverOpts(1200))
	exchangeResumeData(t, client, server)
	require.Eventually(t, serverStore.hasSessions, time.Second, 10*time.Millisecond)
	require.NoError(t, client.Close())
	require.NoError(t, server.Close())

	serverLookups := serverStore.lookupCount()
	resumedClient, resumedServer := handshakeAtAddresses(t, clientAddr, serverAddr, clientAddr, clientOpts, serverOpts(1300))
	t.Cleanup(func() { _ = resumedClient.Close() })
	t.Cleanup(func() { _ = resumedServer.Close() })
	assert.Greater(t, serverStore.lookupCount(), serverLookups)
	select {
	case reason := <-rejections:
		assert.Equal(t, TicketRejectedBindingMismatch, reason)
	case <-time.After(time.Second):
		require.FailNow(t, "MTU mismatch was not reported")
	}
}

func TestSessionTicketBindingReportsExpired(t *testing.T) {
	certificate, err := selfsign.GenerateSelfSigned()
	require.NoError(t, err)
	clientAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 5555}
	serverAddr := &net.UDPAddr{IP: net.ParseIP("203.0.113.20"), Port: 4444}
	clientStore, serverStore := &ticketRecordingStore{}, &ticketRecordingStore{}
	rejections := make(chan TicketRejectionReason, 1)
	clientOpts := []ClientOption{
		WithInsecureSkipVerify(true),
		WithMinVersion(protocol.Version1_3),
		WithMaxVersion(protocol.Version1_3),
		WithCipherSuites(cryptosuite.TLS_AES_128_GCM_SHA256),
		WithSessionStore(clientStore),
	}
	serverOpts := []ServerOption{
		WithCertificates(certificate),
		WithMinVersion(protocol.Version1_3),
		WithMaxVersion(protocol.Version1_3),
		WithCipherSuites(cryptosuite.TLS_AES_128_GCM_SHA256),
		WithSessionStore(serverStore, WithOnTicketRejected(func(reason TicketRejectionReason, _ error) {
			select {
			case rejections <- reason:
			default:
			}
		})),
	}

	client, server := handshakeAtAddresses(t, clientAddr, serverAddr, clientAddr, clientOpts, serverOpts)
	exchangeResumeData(t, client, server)
	require.Eventually(t, serverStore.hasSessions, time.Second, 10*time.Millisecond)
	require.NoError(t, client.Close())
	require.NoError(t, server.Close())
	serverStore.mutateOnlySession(func(session *Session) {
		session.Ticket.CreatedAt = time.Now().Add(-72 * time.Hour)
	})

	serverLookups := serverStore.lookupCount()
	resumedClient, resumedServer := handshakeAtAddresses(t, clientAddr, serverAddr, clientAddr, clientOpts, serverOpts)
	t.Cleanup(func() { _ = resumedClient.Close() })
	t.Cleanup(func() { _ = resumedServer.Close() })
	assert.Greater(t, serverStore.lookupCount(), serverLookups)
	select {
	case reason := <-rejections:
		assert.Equal(t, TicketRejectedExpired, reason)
	case <-time.After(time.Second):
		require.FailNow(t, "expired ticket was not reported")
	}
}

func TestSessionTicketBindingRejectsUnboundLegacyTicket(t *testing.T) {
	certificate, err := selfsign.GenerateSelfSigned()
	require.NoError(t, err)
	clientAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 5555}
	serverAddr := &net.UDPAddr{IP: net.ParseIP("203.0.113.20"), Port: 4444}
	clientStore, serverStore := &ticketRecordingStore{}, &ticketRecordingStore{}
	rejections := make(chan TicketRejectionReason, 1)
	clientOpts := []ClientOption{
		WithInsecureSkipVerify(true),
		WithMinVersion(protocol.Version1_3),
		WithMaxVersion(protocol.Version1_3),
		WithCipherSuites(cryptosuite.TLS_AES_128_GCM_SHA256),
		WithSessionStore(clientStore),
	}
	serverOpts := []ServerOption{
		WithCertificates(certificate),
		WithMinVersion(protocol.Version1_3),
		WithMaxVersion(protocol.Version1_3),
		WithCipherSuites(cryptosuite.TLS_AES_128_GCM_SHA256),
		WithSessionStore(serverStore, WithRequireTicketBinding(), WithOnTicketRejected(func(reason TicketRejectionReason, _ error) {
			select {
			case rejections <- reason:
			default:
			}
		})),
	}

	client, server := handshakeAtAddresses(t, clientAddr, serverAddr, clientAddr, clientOpts, serverOpts)
	exchangeResumeData(t, client, server)
	require.Eventually(t, serverStore.hasSessions, time.Second, 10*time.Millisecond)
	require.NoError(t, client.Close())
	require.NoError(t, server.Close())
	serverStore.mutateOnlySession(func(session *Session) {
		session.Version = SessionVersion1
		session.Ticket.ClientBinding = nil
		session.Ticket.TransportBinding = nil
	})

	serverLookups := serverStore.lookupCount()
	resumedClient, resumedServer := handshakeAtAddresses(t, clientAddr, serverAddr, clientAddr, clientOpts, serverOpts)
	t.Cleanup(func() { _ = resumedClient.Close() })
	t.Cleanup(func() { _ = resumedServer.Close() })
	assert.Greater(t, serverStore.lookupCount(), serverLookups)
	select {
	case reason := <-rejections:
		assert.Equal(t, TicketRejectedBindingRequired, reason)
	case <-time.After(time.Second):
		require.FailNow(t, "unbound legacy ticket was not reported")
	}
}
