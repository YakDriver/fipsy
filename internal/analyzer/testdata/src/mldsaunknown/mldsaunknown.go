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
	if _, err := k.Sign(nil, msg, nil); err != nil { // want `\(\*crypto/mldsa.PrivateKey\).Sign \(unknown\): ML-DSA is approved`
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

// sign gets a key from elsewhere, so only the method shows ML-DSA.
func sign(k *mldsa.PrivateKey, msg []byte) ([]byte, error) {
	return k.SignDeterministic(msg, nil) // want `\(\*crypto/mldsa.PrivateKey\).SignDeterministic \(unknown\): ML-DSA is approved`
}

func encode(pk *mldsa.PublicKey) []byte {
	return pk.Bytes() // want `\(\*crypto/mldsa.PublicKey\).Bytes \(unknown\): ML-DSA is approved`
}
