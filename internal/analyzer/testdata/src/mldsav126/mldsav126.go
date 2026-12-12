// Package mldsav126 uses ML-DSA and ML-KEM with module v1.26.0, which approves both.
package mldsav126

import (
	"crypto/mldsa"
	"crypto/mlkem"
)

func use(seed, pub, msg, sig []byte) error {
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return err
	}
	if _, err := k.Sign(nil, msg, nil); err != nil {
		return err
	}
	if _, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed); err != nil {
		return err
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pub)
	if err != nil {
		return err
	}
	if _, err := mlkem.GenerateKey768(); err != nil {
		return err
	}
	return mldsa.Verify(pk, msg, sig, nil)
}

var generate = mldsa.GenerateKey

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
