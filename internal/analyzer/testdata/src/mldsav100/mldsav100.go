// Package mldsav100 uses ML-DSA and ML-KEM with module v1.0.0, which doesn't have ML-DSA.
package mldsav100

import (
	"crypto/mldsa"
	"crypto/mlkem"
)

func use(seed, pub, msg, sig []byte) error {
	k, err := mldsa.GenerateKey(mldsa.MLDSA65()) // want `crypto/mldsa.GenerateKey \(not-allowed\): ML-DSA isn't in module v1.0.0`
	if err != nil {
		return err
	}
	if _, err := k.Sign(nil, msg, nil); err != nil {
		return err
	}
	if _, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed); err != nil { // want `crypto/mldsa.NewPrivateKey \(not-allowed\): ML-DSA isn't`
		return err
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pub) // want `crypto/mldsa.NewPublicKey \(not-allowed\): ML-DSA isn't`
	if err != nil {
		return err
	}
	if _, err := mlkem.GenerateKey768(); err != nil {
		return err
	}
	return mldsa.Verify(pk, msg, sig, nil) // want `crypto/mldsa.Verify \(not-allowed\): ML-DSA isn't`
}

var generate = mldsa.GenerateKey // want `crypto/mldsa.GenerateKey \(not-allowed\): ML-DSA isn't`

// sign and encode get a key from elsewhere. With no way to make one, they
// can't run, so only the constructors and Verify are reported.
func sign(k *mldsa.PrivateKey, msg []byte) ([]byte, error) {
	return k.SignDeterministic(msg, nil)
}

func encode(pub any) []byte {
	switch pk := pub.(type) {
	case *mldsa.PublicKey:
		return pk.Bytes()
	case interface{ Bytes() []byte }:
		return pk.Bytes()
	}
	return nil
}
