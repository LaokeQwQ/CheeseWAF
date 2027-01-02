package cli

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/cluster/identity"
)

func TestClusterMLDSA65JoinRotateAndMutualTLS(t *testing.T) {
	svc, err := identity.NewMemoryIdentityService(identity.ServiceOptions{ClusterID: "pq-cluster"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := svc.CreateJoinToken("waf", time.Minute, 1)
	if err != nil {
		t.Fatal(err)
	}
	node := identity.NodeIdentity{Role: "waf", NodeID: "pq-node", ClusterID: "pq-cluster", AdvertiseAddr: "127.0.0.1:9444"}
	generate := func(pq bool) clusterJoinLocalIdentity {
		t.Helper()
		opts := clusterJoinOptions{NodeID: node.NodeID, Role: node.Role, MLDSA65: pq}
		id, err := generateClusterJoinLocalIdentity(opts)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	key := generate(true)
	e, err := svc.EnrollNodeWithCSR(token.Value, node, key.CSRPEM)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Bundle.KeyPEM) != 0 {
		t.Fatal("the server must not generate or return the node private key")
	}
	pk, ok := e.Bundle.Certificate.PublicKey.(*mldsa.PublicKey)
	if !ok || pk.Parameters() != mldsa.MLDSA65() || e.Bundle.Certificate.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatal("wrong node certificate profile")
	}
	if err := validateClusterCertificateMaterial(string(e.Bundle.CAPEM), string(e.Bundle.CertPEM), key.KeyPEM, node.NodeID); err != nil {
		t.Fatal(err)
	}
	next := generate(true)
	if err := validateClusterCertificateMaterial(string(e.Bundle.CAPEM), string(e.Bundle.CertPEM), next.KeyPEM, node.NodeID); err == nil {
		t.Fatal("accepted different local key")
	}
	proof := func(id clusterJoinLocalIdentity) []byte {
		t.Helper()
		p, err := clusterCertificateRotationProof(node.NodeID, e.Node.CertificateSerial, id.CSRPEM, key.KeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return []byte(p)
	}
	classical := generate(false)
	if _, err := svc.RotateNodeCertificateWithCSRAndProof(node.NodeID, classical.CSRPEM, proof(classical)); err == nil {
		t.Fatal("accepted node key downgrade")
	}
	rotationProof := proof(next)
	rotated, err := svc.RotateNodeCertificateWithCSRAndProof(node.NodeID, next.CSRPEM, rotationProof)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RotateNodeCertificateWithCSRAndProof(node.NodeID, next.CSRPEM, rotationProof); err == nil {
		t.Fatal("accepted old rotation proof")
	}
	if err := validateClusterCertificateMaterial(string(rotated.Bundle.CAPEM), string(rotated.Bundle.CertPEM), next.KeyPEM, node.NodeID); err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rotated.Bundle.CAPEM) {
		t.Fatal("invalid CA")
	}
	pair, err := tls.X509KeyPair(rotated.Bundle.CertPEM, next.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	deadline := time.Now().Add(10 * time.Second)
	if err := a.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := b.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	server := tls.Server(a, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true})
	client := tls.Client(b, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: node.NodeID})
	result := make(chan error, 1)
	go func() { result <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}
