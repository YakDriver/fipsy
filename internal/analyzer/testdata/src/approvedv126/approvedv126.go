// Package approvedv126 uses approved services that only module v1.26.0
// has. The fixture puts every class in fail_on, so each use gets a
// diagnostic.
package approvedv126

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
)

func keys(params mldsa.Parameters) {
	mldsa.GenerateKey(mldsa.MLDSA65()) // want `crypto/mldsa.GenerateKey \(approved\): ML-DSA key generation` `crypto/mldsa.MLDSA65 \(unassessed\)`
	p := mldsa.MLDSA87()               // want `crypto/mldsa.MLDSA87 \(unassessed\)`
	mldsa.GenerateKey(p)               // want `crypto/mldsa.GenerateKey \(approved\)`
	// A parameter set fipsy can't trace.
	mldsa.GenerateKey(params) // want `crypto/mldsa.GenerateKey \(unassessed\)`
}

func signatures(msg, mu, sig []byte, pk *mldsa.PublicKey, opts crypto.SignerOpts) {
	sk, _ := mldsa.GenerateKey(mldsa.MLDSA44())                   // want `crypto/mldsa.GenerateKey \(approved\)` `crypto/mldsa.MLDSA44 \(unassessed\)`
	sk.Sign(nil, msg, nil)                                        // want `\(\*crypto/mldsa.PrivateKey\).Sign \(approved\): ML-DSA signature generation`
	sk.Sign(rand.Reader, msg, &mldsa.Options{Context: "context"}) // want `\(\*crypto/mldsa.PrivateKey\).Sign \(approved\)`
	sk.SignDeterministic(mu, crypto.MLDSAMu)                      // want `\(\*crypto/mldsa.PrivateKey\).SignDeterministic \(approved\)`
	mldsa.Verify(pk, msg, sig, nil)                               // want `crypto/mldsa.Verify \(approved\)`
	// Options fipsy can't resolve, or a hash Sign rejects.
	sk.Sign(nil, msg, opts)          // want `\(\*crypto/mldsa.PrivateKey\).Sign \(unassessed\)`
	sk.Sign(nil, msg, crypto.SHA256) // want `\(\*crypto/mldsa.PrivateKey\).Sign \(unassessed\)`
}
