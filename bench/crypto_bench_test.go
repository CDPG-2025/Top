// Package bench measures cost of TOP's per-request cryptographic primitives
// in isolation. Run with:
//   go test -v ./bench/ -run TestBench -count=1
//
// All timings are in milliseconds. Iteration count N is set high enough that
// p50/p95/p99 percentiles are stable.
package bench

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"sort"
	"testing"
	"time"
)

const N = 10000

func loadKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	data, err := os.ReadFile("/home/azureuser/Top/keys/orch_private.pem")
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("not a PEM block")
	}
	if priv, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return priv
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	priv, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		t.Fatal("not RSA")
	}
	return priv
}

func percentiles(label string, durations []time.Duration) {
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p := func(pp int) float64 {
		idx := (pp * len(durations)) / 100
		if idx >= len(durations) {
			idx = len(durations) - 1
		}
		return float64(durations[idx].Microseconds()) / 1000.0
	}
	var total time.Duration
	for _, d := range durations {
		total += d
	}
	mean := float64(total.Microseconds()) / float64(len(durations)) / 1000.0
	fmt.Printf("RESULT %s n=%d mean=%.3fms p50=%.3fms p95=%.3fms p99=%.3fms min=%.3fms max=%.3fms\n",
		label, len(durations), mean, p(50), p(95), p(99),
		float64(durations[0].Microseconds())/1000.0,
		float64(durations[len(durations)-1].Microseconds())/1000.0,
	)
}

// Consumer HMAC-SHA256 over a synthetic contract hash + JWT claims tuple.
// The HMAC key length and message structure mirror the production pipeline.
func TestBenchHMAC(t *testing.T) {
	key := []byte("de9fccdfc90dc4177d59a77e762f6ddbad728430e7ae1f85454686ca76b8cb46")
	// Representative contract hash || uid || sid || iat (about 100 bytes total).
	msg := make([]byte, 100)
	if _, err := rand.Read(msg); err != nil {
		t.Fatal(err)
	}

	// Warm-up: 100 iterations to settle CPU caches / branch predictor.
	for i := 0; i < 100; i++ {
		mac := hmac.New(sha256.New, key)
		mac.Write(msg)
		_ = mac.Sum(nil)
	}

	durations := make([]time.Duration, N)
	for i := 0; i < N; i++ {
		start := time.Now()
		mac := hmac.New(sha256.New, key)
		mac.Write(msg)
		_ = mac.Sum(nil)
		durations[i] = time.Since(start)
	}
	percentiles("consumer_hmac_sha256", durations)
}

// Orchestrator RSA-PKCS1v15-SHA256 sign over a 32-byte canonical contract hash.
func TestBenchRSASign(t *testing.T) {
	priv := loadKey(t)
	if priv.N.BitLen() != 2048 {
		t.Fatalf("expected RSA-2048, got %d bits", priv.N.BitLen())
	}
	hash := sha256.Sum256([]byte("benchmark-canonical-contract-hash"))

	// Warm-up: 50 sign ops (RSA is expensive, fewer warm-up cycles than HMAC).
	for i := 0; i < 50; i++ {
		_, _ = rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, hash[:])
	}

	durations := make([]time.Duration, N)
	for i := 0; i < N; i++ {
		start := time.Now()
		_, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, hash[:])
		durations[i] = time.Since(start)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
	}
	percentiles("orchestrator_rsa_sign", durations)
}
