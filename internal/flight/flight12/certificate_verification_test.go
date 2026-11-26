// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package flight12

import (
	"crypto/x509"
	"errors"
	"testing"

	dtlsconfig "github.com/pion/dtls/v4/internal/config"
	dtlsstate "github.com/pion/dtls/v4/internal/state"
	"github.com/pion/dtls/v4/pkg/crypto/selfsign"
	"github.com/pion/dtls/v4/pkg/protocol/alert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newPeerIdentityState(t *testing.T) *dtlsstate.State12 {
	t.Helper()

	certificate, err := selfsign.GenerateSelfSigned()
	require.NoError(t, err)

	state := dtlsstate.NewState12(false)
	state.PeerCertificates = certificate.Certificate

	return &state
}

func rootPoolForState(t *testing.T, state *dtlsstate.State12) *x509.CertPool {
	t.Helper()

	pool := x509.NewCertPool()
	for _, certificate := range state.PeerCertificates {
		cert, err := x509.ParseCertificate(certificate)
		require.NoError(t, err)
		pool.AddCert(cert)
	}

	return pool
}

func TestVerifyPeerIdentityServerRole(t *testing.T) {
	t.Run("verifies chain against roots and server name", func(t *testing.T) {
		state := newPeerIdentityState(t)
		cfg := &dtlsconfig.HandshakeConfig{RootCAs: rootPoolForState(t, state)}

		dtlsAlert, err := verifyPeerIdentity(serverCertificate, state, cfg)
		require.NoError(t, err)
		assert.Nil(t, dtlsAlert)
	})

	t.Run("rejects an untrusted chain", func(t *testing.T) {
		state := newPeerIdentityState(t)
		cfg := &dtlsconfig.HandshakeConfig{RootCAs: x509.NewCertPool()}

		dtlsAlert, err := verifyPeerIdentity(serverCertificate, state, cfg)
		require.Error(t, err)
		require.NotNil(t, dtlsAlert)
		assert.Equal(t, alert.Fatal, dtlsAlert.Level)
		assert.Equal(t, alert.BadCertificate, dtlsAlert.Description)
	})

	t.Run("insecure skip still invokes the callback", func(t *testing.T) {
		state := newPeerIdentityState(t)
		callbackInvoked := false
		cfg := &dtlsconfig.HandshakeConfig{
			InsecureSkipVerify: true,
			RootCAs:            x509.NewCertPool(),
			VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
				callbackInvoked = true

				return nil
			},
		}

		dtlsAlert, err := verifyPeerIdentity(serverCertificate, state, cfg)
		require.NoError(t, err)
		assert.Nil(t, dtlsAlert)
		assert.True(t, callbackInvoked)
	})

	t.Run("surfaces callback errors", func(t *testing.T) {
		state := newPeerIdentityState(t)
		callbackErr := errors.New("callback rejected")
		cfg := &dtlsconfig.HandshakeConfig{
			RootCAs: rootPoolForState(t, state),
			VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
				return callbackErr
			},
		}

		dtlsAlert, err := verifyPeerIdentity(serverCertificate, state, cfg)
		require.ErrorIs(t, err, callbackErr)
		require.NotNil(t, dtlsAlert)
		assert.Equal(t, alert.BadCertificate, dtlsAlert.Description)
	})
}

func TestVerifyPeerIdentityClientRole(t *testing.T) {
	t.Run("no client auth skips chain verification but keeps the callback", func(t *testing.T) {
		state := newPeerIdentityState(t)
		callbackInvoked := false
		cfg := &dtlsconfig.HandshakeConfig{
			ClientAuth: dtlsconfig.NoClientCert,
			ClientCAs:  x509.NewCertPool(),
			VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
				callbackInvoked = true

				return nil
			},
		}

		dtlsAlert, err := verifyPeerIdentity(clientCertificate, state, cfg)
		require.NoError(t, err)
		assert.Nil(t, dtlsAlert)
		assert.False(t, state.PeerCertificatesVerified)
		assert.True(t, callbackInvoked)
	})

	t.Run("verification policy marks the peer verified", func(t *testing.T) {
		state := newPeerIdentityState(t)
		cfg := &dtlsconfig.HandshakeConfig{
			ClientAuth: dtlsconfig.RequireAndVerifyClientCert,
			ClientCAs:  rootPoolForState(t, state),
		}

		dtlsAlert, err := verifyPeerIdentity(clientCertificate, state, cfg)
		require.NoError(t, err)
		assert.Nil(t, dtlsAlert)
		assert.True(t, state.PeerCertificatesVerified)
	})

	t.Run("rejects an untrusted client chain", func(t *testing.T) {
		state := newPeerIdentityState(t)
		cfg := &dtlsconfig.HandshakeConfig{
			ClientAuth: dtlsconfig.VerifyClientCertIfGiven,
			ClientCAs:  x509.NewCertPool(),
		}

		dtlsAlert, err := verifyPeerIdentity(clientCertificate, state, cfg)
		require.Error(t, err)
		require.NotNil(t, dtlsAlert)
		assert.Equal(t, alert.BadCertificate, dtlsAlert.Description)
		assert.False(t, state.PeerCertificatesVerified)
	})

	t.Run("insecure skip does not weaken server client auth", func(t *testing.T) {
		state := newPeerIdentityState(t)
		cfg := &dtlsconfig.HandshakeConfig{
			InsecureSkipVerify: true,
			ClientAuth:         dtlsconfig.RequireAndVerifyClientCert,
			ClientCAs:          x509.NewCertPool(),
		}

		dtlsAlert, err := verifyPeerIdentity(clientCertificate, state, cfg)
		require.Error(t, err)
		require.NotNil(t, dtlsAlert)
		assert.Equal(t, alert.BadCertificate, dtlsAlert.Description)
		assert.False(t, state.PeerCertificatesVerified)
	})
}
