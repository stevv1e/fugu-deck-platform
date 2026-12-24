package keyguard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

type renewalTestCA struct {
	now   func() time.Time
	ttl   time.Duration
	calls int
	key   *ecdsa.PrivateKey
}

func (c *renewalTestCA) Issue(_ context.Context, csrPEM, id string) (string, error) {
	blk, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return "", err
	}
	if c.key == nil {
		c.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	c.calls++
	now := c.now()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(c.calls)), Subject: pkix.Name{CommonName: id},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(c.ttl),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, csr.PublicKey, c.key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func TestDeviceCertRenewal(t *testing.T) {
	k := newRig(t)
	d := mkDev()
	id := DeviceIDFor(ecJWK(&d.conf.PublicKey).Thumbprint())
	ca := &renewalTestCA{now: k.now, ttl: -time.Hour}
	expired, err := ca.Issue(context.Background(), csrFor(d.sess), id)
	if err != nil {
		t.Fatal(err)
	}
	ca.calls = 0
	ca.ttl = 30 * 24 * time.Hour
	k.srv.Certs = ca
	k.srv.Enroll = &EnrollConfig{StatusURL: statusURL}
	if err := k.srv.Verifier.Devices.Add(&Device{ID: id, User: "renew", SessionPub: &d.sess.PublicKey,
		ConfirmPub: &d.conf.PublicKey, CSR: csrFor(d.sess), CertPEM: expired}); err != nil {
		t.Fatal(err)
	}

	request := func(renew bool, key *ecdsa.PrivateKey) (int, map[string]any) {
		var body map[string]any
		if err := json.Unmarshal(d.statusReq(id, k.now(), key), &body); err != nil {
			t.Fatal(err)
		}
		body["renew"] = renew
		st, raw := k.do("POST", "/v1/devices/status", "tok-cp", j(body), nil)
		var out map[string]any
		_ = json.Unmarshal([]byte(raw), &out)
		return st, out
	}

	thief, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	st, _ := request(true, thief)
	if st != 403 || ca.calls != 0 {
		t.Fatalf("чужой ключ не должен продлевать сертификат: status=%d issues=%d", st, ca.calls)
	}

	st, out := request(false, nil)
	if st != 200 || out["cert_pem"] != expired || ca.calls != 0 {
		t.Fatalf("обычный статус не должен перевыпускать сертификат: status=%d issues=%d", st, ca.calls)
	}
	if _, ok := out["cert_expires"].(float64); !ok {
		t.Fatalf("в статусе нет срока сертификата: %v", out)
	}

	st, out = request(true, nil)
	if st != 200 || ca.calls != 1 || out["cert_pem"] == expired {
		t.Fatalf("истёкший сертификат не продлён: status=%d issues=%d response=%v", st, ca.calls, out)
	}
	renewed := out["cert_pem"].(string)
	expires := int64(out["cert_expires"].(float64))
	if expires <= k.now().Add(29*24*time.Hour).Unix() {
		t.Fatalf("неверный срок нового сертификата: %d", expires)
	}
	blk, _ := pem.Decode([]byte(renewed))
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || !cert.PublicKey.(*ecdsa.PublicKey).Equal(&d.sess.PublicKey) {
		t.Fatalf("новый сертификат не на исходный ключ сессии: %v", err)
	}

	st, out = request(true, nil)
	if st != 200 || ca.calls != 1 || out["cert_pem"] != renewed {
		t.Fatalf("свежий сертификат не должен перевыпускаться: status=%d issues=%d", st, ca.calls)
	}
	if err := k.srv.Verifier.Devices.Revoke(id); err != nil {
		t.Fatal(err)
	}
	st, out = request(true, nil)
	if st != 200 || out["status"] != "revoked" || ca.calls != 1 || out["cert_pem"] != nil {
		t.Fatalf("отозванное устройство не должно получать сертификат: status=%d issues=%d response=%v", st, ca.calls, out)
	}
}
