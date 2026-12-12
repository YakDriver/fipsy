// Package mldsaunknown uses ML-DSA and ML-KEM when the target's module isn't known.
package mldsaunknown

import (
	"crypto/mldsa"
	"crypto/mlkem"
)

func use(seed, pub, msg, sig []byte) error {
	k, err := mldsa.GenerateKey(mldsa.MLDSA65()) // want `crypto/mldsa.GenerateKey \(unknown\): ML-DSA is approved from module v1.26.0`
	if err != nil {
		return err
	}
	if _, err := k.Sign(nil, msg, nil); err != nil {
		return err
	}
	if _, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed); err != nil { // want `crypto/mldsa.NewPrivateKey \(unknown\): ML-DSA is approved`
		return err
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pub) // want `crypto/mldsa.NewPublicKey \(unknown\): ML-DSA is approved`
	if err != nil {
		return err
	}
	if _, err := mlkem.GenerateKey768(); err != nil {
		return err
	}
	return mldsa.Verify(pk, msg, sig, nil) // want `crypto/mldsa.Verify \(unknown\): ML-DSA is approved`
}

var generate = mldsa.GenerateKey // want `crypto/mldsa.GenerateKey \(unknown\): ML-DSA is approved`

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
