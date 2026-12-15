// Package approvedv126 uses approved services that only module v1.26.0
// has. The fixture puts every class in fail_on, so each use gets a
// diagnostic.
package approvedv126

import "crypto/mldsa"

func keys(params mldsa.Parameters) {
	mldsa.GenerateKey(mldsa.MLDSA65()) // want `crypto/mldsa.GenerateKey \(approved\): ML-DSA key generation` `crypto/mldsa.MLDSA65 \(unassessed\)`
	p := mldsa.MLDSA87()               // want `crypto/mldsa.MLDSA87 \(unassessed\)`
	mldsa.GenerateKey(p)               // want `crypto/mldsa.GenerateKey \(approved\)`
	// A parameter set fipsy can't trace.
	mldsa.GenerateKey(params) // want `crypto/mldsa.GenerateKey \(unassessed\)`
}
