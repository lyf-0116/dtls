// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package flight12

import (
	"crypto/x509"

	dtlsconfig "github.com/pion/dtls/v4/internal/config"
	dtlscrypto "github.com/pion/dtls/v4/internal/handshakecrypto"
	dtlsstate "github.com/pion/dtls/v4/internal/state"
	"github.com/pion/dtls/v4/pkg/crypto/signaturehash"
	"github.com/pion/dtls/v4/pkg/protocol/alert"
)

// certificateRole selects which chain verification policy and gating switch
// applies to the peer certificate.
type certificateRole int

const (
	// serverCertificate is verified by the client against RootCAs and ServerName.
	serverCertificate certificateRole = iota
	// clientCertificate is verified by the server against ClientCAs according to ClientAuth.
	clientCertificate
)

// certSignatureSchemes resolves the certificate-specific signature schemes,
// falling back to the negotiated signature_algorithms when the
// signature_algorithms_cert extension was not offered.
func certSignatureSchemes(cfg *dtlsconfig.HandshakeConfig) []signaturehash.Algorithm {
	certAlgs := cfg.LocalCertSignatureSchemes
	if len(certAlgs) == 0 {
		certAlgs = cfg.LocalSignatureSchemes
	}

	return certAlgs
}

// verifyPeerIdentity runs chain verification and the external
// VerifyPeerCertificate callback through a single path.
//
// The two gating switches stay independent: the client side skips chain
// verification only with InsecureSkipVerify, while the server side verifies
// only when ClientAuth requests it. Neither switch affects the other role, and
// the callback is always invoked whenever it is configured. The returned alert
// and error are paired at this single call site so callers cannot drift.
func verifyPeerIdentity(role certificateRole, state *dtlsstate.State12, cfg *dtlsconfig.HandshakeConfig) (*alert.Alert, error) {
	var (
		chains   [][]*x509.Certificate
		verified bool
		err      error
	)

	switch role {
	case serverCertificate:
		if !cfg.InsecureSkipVerify {
			chains, err = dtlscrypto.VerifyServerCert(
				state.PeerCertificates, cfg.RootCAs, cfg.ServerName, certSignatureSchemes(cfg),
			)
			verified = true
		}
	case clientCertificate:
		if cfg.ClientAuth >= dtlsconfig.VerifyClientCertIfGiven {
			chains, err = dtlscrypto.VerifyClientCert(
				state.PeerCertificates, cfg.ClientCAs, certSignatureSchemes(cfg),
			)
			verified = true
		}
	}
	if err != nil {
		return certificateVerificationAlert(err), err
	}

	if cfg.VerifyPeerCertificate != nil {
		if err := cfg.VerifyPeerCertificate(state.PeerCertificates, chains); err != nil {
			return certificateVerificationAlert(err), err
		}
	}

	if role == clientCertificate {
		state.PeerCertificatesVerified = verified
	}

	return nil, nil //nolint:nilnil
}

func certificateVerificationAlert(err error) *alert.Alert {
	if err == nil {
		return nil
	}

	return &alert.Alert{Level: alert.Fatal, Description: alert.BadCertificate}
}
