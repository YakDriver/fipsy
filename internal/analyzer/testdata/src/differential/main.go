// Command differential runs one use of the standard library's cryptography
// per case and prints how each ended: ok, error, or panic. The differential
// test builds it with GOFIPS140, runs it under GODEBUG=fips140=only, and
// compares each result with the analyzer's class for the case.
//
// Each case is a function whose name is the case's. Every use in it but
// the one under test is approved, and keys are made in the case, so the
// analyzer can follow them.
package main

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/md5"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"hash/fnv"
	mrand "math/rand"
	"strings"
)

var cases = []struct {
	name string
	f    func() error
}{
	{"sha256Sum", sha256Sum},
	{"aesCBC", aesCBC},
	{"aesCBCDecrypt", aesCBCDecrypt},
	{"aesCTR", aesCTR},
	{"gcmRandomNonce", gcmRandomNonce},
	{"gcmCallerNonce", gcmCallerNonce},
	{"gcmDecryptOnly", gcmDecryptOnly},
	{"ecb", ecb},
	{"cfb", cfb},
	{"ofb", ofb},
	{"cbcNotAES", cbcNotAES},
	{"md5Sum", md5Sum},
	{"pemEncryption", pemEncryption},
	{"sha1Sum", sha1Sum},
	{"desCipher", desCipher},
	{"rc4Cipher", rc4Cipher},
	{"dsaParameters", dsaParameters},
	{"x25519", x25519},
	{"hpkeChaCha20Poly1305", hpkeChaCha20Poly1305},
	{"hpkeXWing", hpkeXWing},
	{"hpkeSealAES", hpkeSealAES},
	{"hpkeOpenAES", hpkeOpenAES},
	{"hpkeNewAEADAES", hpkeNewAEADAES},
	{"hpkeNewAEADChaCha20Poly1305", hpkeNewAEADChaCha20Poly1305},
	{"hpkeNewKEMX25519", hpkeNewKEMX25519},
	{"mlkemEncapsulate", mlkemEncapsulate},
	{"mlkem768", mlkem768},
	{"mlkemFromSeed", mlkemFromSeed},
	{"mldsaSign", mldsaSign},
	{"mldsaVerify", mldsaVerify},
	{"randPrime", randPrime},
	{"hmacApproved", hmacApproved},
	{"hmacShortKey", hmacShortKey},
	{"hmacMathRandKey", hmacMathRandKey},
	{"hmacFNV", hmacFNV},
	{"hkdfApproved", hkdfApproved},
	{"hkdfExtractExpand", hkdfExtractExpand},
	{"hkdfShortSecret", hkdfShortSecret},
	{"hkdfFNV", hkdfFNV},
	{"pbkdf2Approved", pbkdf2Approved},
	{"pbkdf2ShortSalt", pbkdf2ShortSalt},
	{"pbkdf2FNV", pbkdf2FNV},
	{"pbkdf2ShortKey", pbkdf2ShortKey},
	{"pbkdf2FewIterations", pbkdf2FewIterations},
	{"rsaGenerate", rsaGenerate},
	{"rsaGenerate1024", rsaGenerate1024},
	{"rsaGenerateOdd", rsaGenerateOdd},
	{"rsaMultiPrime", rsaMultiPrime},
	{"rsaGenerateCustomReader", rsaGenerateCustomReader},
	{"rsaSignPKCS1v15", rsaSignPKCS1v15},
	{"rsaSignPKCS1v15SHA1", rsaSignPKCS1v15SHA1},
	{"rsaSignPSS", rsaSignPSS},
	{"rsaSignPSSLongSalt", rsaSignPSSLongSalt},
	{"rsaSignPSSCustomReader", rsaSignPSSCustomReader},
	{"rsaVerifyPSS", rsaVerifyPSS},
	{"rsaEncryptOAEP", rsaEncryptOAEP},
	{"rsaEncryptOAEPCustomReader", rsaEncryptOAEPCustomReader},
	{"rsaEncryptOAEPMGFSHA1", rsaEncryptOAEPMGFSHA1},
	{"rsaEncryptPKCS1v15", rsaEncryptPKCS1v15},
	{"rsaDecryptPKCS1v15", rsaDecryptPKCS1v15},
	{"ecdsaSign", ecdsaSign},
	{"ecdsaSignDigest", ecdsaSignDigest},
	{"ecdsaSignDeterministic", ecdsaSignDeterministic},
	{"ecdsaSignDeterministicSHA1", ecdsaSignDeterministicSHA1},
	{"ecdsaSignRandomSHA1", ecdsaSignRandomSHA1},
	{"ecdsaGenerateCustomReader", ecdsaGenerateCustomReader},
	{"ecdsaSignCustomReader", ecdsaSignCustomReader},
	{"ed25519Sign", ed25519Sign},
	{"ed25519phContext", ed25519phContext},
	{"ed25519ctx", ed25519ctx},
	{"ed25519ctxVerify", ed25519ctxVerify},
	{"ed25519GenerateCustomReader", ed25519GenerateCustomReader},
	{"ecdhGenerate", ecdhGenerate},
	{"ecdhGenerateCustomReader", ecdhGenerateCustomReader},
	{"ecdhSharedSecret", ecdhSharedSecret},
	{"shake", shake},
	{"sha512Sum", sha512Sum},
	{"sha3Digest", sha3Digest},
	{"hmacSHA3", hmacSHA3},
	{"hashNew", hashNew},
}

func main() {
	fmt.Println("enforced", fips140.Enforced())
	for _, c := range cases {
		result, msg := run(c.f)
		fmt.Println(c.name, result, strings.ReplaceAll(msg, "\n", " "))
	}
}

func run(f func() error) (result, msg string) {
	defer func() {
		if r := recover(); r != nil {
			result, msg = "panic", fmt.Sprint(r)
		}
	}()
	if err := f(); err != nil {
		return "error", err.Error()
	}
	return "ok", ""
}

// customReader is a random source that isn't crypto/rand.Reader. Its bytes
// aren't zero, so key generation that reads it can't loop on a zero
// scalar.
func customReader() *bytes.Reader {
	b := make([]byte, 1<<16)
	for i := range b {
		b[i] = byte(i%251 + 1)
	}
	return bytes.NewReader(b)
}

type blockWrap struct{ cipher.Block }

func sha256Sum() error {
	sha256.Sum256(nil)
	return nil
}

func sha512Sum() error {
	sha512.Sum512_256(nil)
	sha512.New384().Sum(nil)
	return nil
}

func sha3Digest() error {
	h := sha3.New256()
	h.Write([]byte("message"))
	h.Sum(nil)
	sha3.Sum512(nil)
	return nil
}

func aesCBC() error {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		return err
	}
	buf := make([]byte, aes.BlockSize)
	cipher.NewCBCEncrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(buf, buf)
	return nil
}

func aesCBCDecrypt() error {
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		return err
	}
	buf := make([]byte, aes.BlockSize)
	cipher.NewCBCDecrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(buf, buf)
	return nil
}

func aesCTR() error {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		return err
	}
	buf := make([]byte, 20)
	cipher.NewCTR(block, make([]byte, aes.BlockSize)).XORKeyStream(buf, buf)
	return nil
}

func gcmRandomNonce() error {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return err
	}
	aead.Seal(nil, nil, []byte("message"), nil)
	return nil
}

func gcmCallerNonce() error {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	aead.Seal(nil, make([]byte, 12), nil, nil)
	return nil
}

func gcmDecryptOnly() error {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	_, _ = aead.Open(nil, make([]byte, 12), make([]byte, 16), nil)
	return nil
}

func ecb() error {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		return err
	}
	block.Encrypt(make([]byte, 16), make([]byte, 16))
	return nil
}

func cfb() error {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		return err
	}
	cipher.NewCFBEncrypter(block, make([]byte, aes.BlockSize))
	return nil
}

func ofb() error {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		return err
	}
	cipher.NewOFB(block, make([]byte, aes.BlockSize))
	return nil
}

func cbcNotAES() error {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		return err
	}
	cipher.NewCBCEncrypter(blockWrap{block}, make([]byte, aes.BlockSize))
	return nil
}

func md5Sum() error {
	md5.Sum(nil)
	return nil
}

// pemEncryption encrypts with AES, so only the MD5 key derivation is
// outside the module.
func pemEncryption() error {
	_, err := x509.EncryptPEMBlock(rand.Reader, "TEST", []byte("data"), []byte("password"), x509.PEMCipherAES256)
	return err
}

func sha1Sum() error {
	sha1.Sum(nil)
	return nil
}

func desCipher() error {
	_, err := des.NewCipher(make([]byte, 8))
	return err
}

func rc4Cipher() error {
	_, err := rc4.NewCipher(make([]byte, 16))
	return err
}

func dsaParameters() error {
	return dsa.GenerateParameters(&dsa.Parameters{}, rand.Reader, dsa.L1024N160)
}

func x25519() error {
	_, err := ecdh.X25519().GenerateKey(rand.Reader)
	return err
}

func hpkeChaCha20Poly1305() error {
	k, err := hpke.MLKEM768().GenerateKey()
	if err != nil {
		return err
	}
	_, err = hpke.Seal(k.PublicKey(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), nil, nil)
	return err
}

// hpkeXWing uses the hybrid MLKEM768-X25519 KEM. fips140=only allows it,
// though X25519 alone isn't. The export-only AEAD keeps AES-GCM out of the
// case.
func hpkeXWing() error {
	k, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return err
	}
	_, s, err := hpke.NewSender(k.PublicKey(), hpke.HKDFSHA256(), hpke.ExportOnly(), nil)
	if err != nil {
		return err
	}
	_, err = s.Export("context", 32)
	return err
}

func hpkeSealAES() error {
	k, err := hpke.MLKEM768().GenerateKey()
	if err != nil {
		return err
	}
	_, err = hpke.Seal(k.PublicKey(), hpke.HKDFSHA256(), hpke.AES128GCM(), nil, []byte("message"))
	return err
}

// hpkeSealedAES is "message" sealed with AES-128-GCM to the DHKEM(P-256)
// key pair derived from 32 zero bytes, so hpkeOpenAES can open it without
// sealing.
const hpkeSealedAES = "042e8b131078148b9c27558ba399caa26cc4fc7b45cfb739a437c4aaf66ebce60340b460371b6f81239df495ea7e38f47f6ec6ef705ea46b4dbbe8abf879a4f233dddf9db07ee95af4383bc713022f78ca45b4fa0e056cb6"

func hpkeOpenAES() error {
	k, err := hpke.DHKEM(ecdh.P256()).DeriveKeyPair(make([]byte, 32))
	if err != nil {
		return err
	}
	ct, err := hex.DecodeString(hpkeSealedAES)
	if err != nil {
		return err
	}
	pt, err := hpke.Open(k, hpke.HKDFSHA256(), hpke.AES128GCM(), nil, ct)
	if err == nil && string(pt) != "message" {
		return errors.New("opened the wrong message")
	}
	return err
}

func hpkeNewAEADAES() error {
	aead, err := hpke.NewAEAD(0x0001)
	if err != nil {
		return err
	}
	k, err := hpke.MLKEM768().GenerateKey()
	if err != nil {
		return err
	}
	_, err = hpke.Seal(k.PublicKey(), hpke.HKDFSHA256(), aead, nil, []byte("message"))
	return err
}

func hpkeNewAEADChaCha20Poly1305() error {
	aead, err := hpke.NewAEAD(0x0003)
	if err != nil {
		return err
	}
	k, err := hpke.MLKEM768().GenerateKey()
	if err != nil {
		return err
	}
	_, err = hpke.Seal(k.PublicKey(), hpke.HKDFSHA256(), aead, nil, []byte("message"))
	return err
}

func hpkeNewKEMX25519() error {
	kem, err := hpke.NewKEM(0x0020)
	if err != nil {
		return err
	}
	_, err = kem.GenerateKey()
	return err
}

func mlkemEncapsulate() error {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return err
	}
	dk.EncapsulationKey().Encapsulate()
	return nil
}

// mlkem768 generates a key, encapsulates to it, and decapsulates.
func mlkem768() error {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return err
	}
	_, ct := dk.EncapsulationKey().Encapsulate()
	_, err = dk.Decapsulate(ct)
	return err
}

// mlkemFromSeed makes a key from a seed, which is unassessed, and
// encapsulates to its parsed encapsulation key.
func mlkemFromSeed() error {
	dk, err := mlkem.NewDecapsulationKey1024(make([]byte, mlkem.SeedSize))
	if err != nil {
		return err
	}
	ek, err := mlkem.NewEncapsulationKey1024(dk.EncapsulationKey().Bytes())
	if err != nil {
		return err
	}
	ek.Encapsulate()
	return nil
}

func mldsaSign() error {
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return err
	}
	_, err = k.Sign(nil, []byte("message"), nil)
	return err
}

// mldsaVerify verifies a valid signature against a public key decoded
// from its encoding, as a verifier that has only the encoding would. With
// module v1.0.0 there's no key to make, so Verify gets a nil key, which its
// stub ignores, and the result is Verify's own.
func mldsaVerify() error {
	p := mldsa.MLDSA44()
	msg := []byte("message")
	var pk *mldsa.PublicKey
	var sig []byte
	if fips140.Version() != "v1.0.0" {
		sk, err := mldsa.NewPrivateKey(p, make([]byte, mldsa.PrivateKeySize))
		if err != nil {
			return err
		}
		if sig, err = sk.SignDeterministic(msg, nil); err != nil {
			return err
		}
		if pk, err = mldsa.NewPublicKey(p, sk.PublicKey().Bytes()); err != nil {
			return err
		}
	}
	return mldsa.Verify(pk, msg, sig, nil)
}

func randPrime() error {
	_, err := rand.Prime(rand.Reader, 64)
	return err
}

func hmacApproved() error {
	hmac.New(sha256.New, make([]byte, 32))
	return nil
}

func hmacSHA3() error {
	hmac.New(func() hash.Hash { return sha3.New384() }, make([]byte, 32))
	return nil
}

// hashNew hashes with the implementations the standard library registers,
// the module's, through (crypto.Hash).New.
func hashNew() error {
	h := crypto.SHA256.New()
	h.Write([]byte("message"))
	h.Sum(nil)
	crypto.SHA384.New().Sum(nil)
	hmac.New(crypto.SHA512.New, make([]byte, 32))
	return nil
}

func hmacShortKey() error {
	hmac.New(sha256.New, make([]byte, 10))
	return nil
}

// hmacMathRandKey's key is from math/rand, which fips140=only doesn't
// check.
func hmacMathRandKey() error {
	key := make([]byte, 32)
	mrand.Read(key)
	hmac.New(sha256.New, key)
	return nil
}

func hmacFNV() error {
	hmac.New(fnv.New128, make([]byte, 32))
	return nil
}

func hkdfApproved() error {
	_, err := hkdf.Key(sha256.New, make([]byte, 16), nil, "", 16)
	return err
}

// hkdfExtractExpand runs the two steps apart. fipsy doesn't track
// Extract's output length, so Expand gets a key of known length.
func hkdfExtractExpand() error {
	if _, err := hkdf.Extract(sha256.New, make([]byte, 16), nil); err != nil {
		return err
	}
	_, err := hkdf.Expand(sha256.New, make([]byte, 32), "", 16)
	return err
}

func hkdfShortSecret() error {
	_, err := hkdf.Key(sha256.New, make([]byte, 10), nil, "", 16)
	return err
}

func hkdfFNV() error {
	_, err := hkdf.Key(fnv.New128, make([]byte, 16), nil, "", 16)
	return err
}

func pbkdf2Approved() error {
	_, err := pbkdf2.Key(sha256.New, "password", make([]byte, 16), 1000, 32)
	return err
}

func pbkdf2ShortSalt() error {
	_, err := pbkdf2.Key(sha256.New, "password", make([]byte, 10), 1000, 32)
	return err
}

func pbkdf2FNV() error {
	_, err := pbkdf2.Key(fnv.New128, "password", make([]byte, 16), 1000, 32)
	return err
}

func pbkdf2ShortKey() error {
	_, err := pbkdf2.Key(sha256.New, "password", make([]byte, 16), 1000, 10)
	return err
}

func pbkdf2FewIterations() error {
	_, err := pbkdf2.Key(sha256.New, "password", make([]byte, 16), 1, 32)
	return err
}

func rsaGenerate() error {
	_, err := rsa.GenerateKey(rand.Reader, 2048)
	return err
}

func rsaGenerate1024() error {
	_, err := rsa.GenerateKey(rand.Reader, 1024)
	return err
}

func rsaGenerateOdd() error {
	_, err := rsa.GenerateKey(rand.Reader, 2049)
	return err
}

func rsaMultiPrime() error {
	_, err := rsa.GenerateMultiPrimeKey(rand.Reader, 3, 2048)
	return err
}

func rsaGenerateCustomReader() error {
	_, err := rsa.GenerateKey(customReader(), 2048)
	return err
}

func rsaSignPKCS1v15() error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	_, err = rsa.SignPKCS1v15(nil, priv, crypto.SHA256, make([]byte, 32))
	return err
}

func rsaSignPKCS1v15SHA1() error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	_, err = rsa.SignPKCS1v15(nil, priv, crypto.SHA1, make([]byte, 20))
	return err
}

func rsaSignPSS() error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	_, err = rsa.SignPSS(rand.Reader, priv, crypto.SHA256, make([]byte, 32), nil)
	return err
}

func rsaSignPSSLongSalt() error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	_, err = rsa.SignPSS(rand.Reader, priv, crypto.SHA256, make([]byte, 32), &rsa.PSSOptions{SaltLength: 64})
	return err
}

func rsaSignPSSCustomReader() error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	_, err = rsa.SignPSS(customReader(), priv, crypto.SHA256, make([]byte, 32), nil)
	return err
}

func rsaVerifyPSS() error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	digest := make([]byte, 32)
	sig, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		return err
	}
	return rsa.VerifyPSS(&priv.PublicKey, crypto.SHA256, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
}

func rsaEncryptOAEP() error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	_, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, make([]byte, 32), nil)
	return err
}

func rsaEncryptOAEPCustomReader() error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	_, err = rsa.EncryptOAEP(sha256.New(), customReader(), &priv.PublicKey, make([]byte, 32), nil)
	return err
}

func rsaEncryptOAEPMGFSHA1() error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	_, err = rsa.EncryptOAEPWithOptions(rand.Reader, &priv.PublicKey, make([]byte, 32), &rsa.OAEPOptions{Hash: crypto.SHA256, MGFHash: crypto.SHA1})
	return err
}

func rsaEncryptPKCS1v15() error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	_, err = rsa.EncryptPKCS1v15(rand.Reader, &priv.PublicKey, make([]byte, 32))
	return err
}

func rsaDecryptPKCS1v15() error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	_, err = rsa.DecryptPKCS1v15(nil, priv, make([]byte, 256))
	// A decryption error is about the ciphertext, not the policy.
	if errors.Is(err, rsa.ErrDecryption) {
		return nil
	}
	return err
}

func ecdsaSign() error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	_, err = ecdsa.SignASN1(rand.Reader, k, make([]byte, 32))
	return err
}

func ecdsaSignDigest() error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte("message"))
	sig, err := ecdsa.SignASN1(rand.Reader, k, digest[:])
	if err != nil {
		return err
	}
	if !ecdsa.VerifyASN1(&k.PublicKey, digest[:], sig) {
		return errors.New("ecdsa: signature doesn't verify")
	}
	return nil
}

func ecdsaSignDeterministic() error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte("message"))
	_, err = k.Sign(nil, sum[:], crypto.SHA256)
	return err
}

func ecdsaSignDeterministicSHA1() error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	_, err = k.Sign(nil, make([]byte, 20), crypto.SHA1)
	return err
}

func ecdsaSignRandomSHA1() error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	_, err = k.Sign(rand.Reader, make([]byte, 20), crypto.SHA1)
	return err
}

func ecdsaGenerateCustomReader() error {
	_, err := ecdsa.GenerateKey(elliptic.P256(), customReader())
	return err
}

func ecdsaSignCustomReader() error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	_, err = ecdsa.SignASN1(customReader(), k, make([]byte, 32))
	return err
}

func ed25519Sign() error {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	_, err = k.Sign(nil, make([]byte, 32), crypto.Hash(0))
	return err
}

func ed25519phContext() error {
	_, k, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	_, err = k.Sign(nil, make([]byte, 64), &ed25519.Options{Hash: crypto.SHA512, Context: "ctx"})
	return err
}

func ed25519ctx() error {
	_, k, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	_, err = k.Sign(nil, make([]byte, 32), &ed25519.Options{Context: "ctx"})
	return err
}

func ed25519ctxVerify() error {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	err = ed25519.VerifyWithOptions(pub, make([]byte, 32), make([]byte, ed25519.SignatureSize), &ed25519.Options{Context: "ctx"})
	// A bad signature is about the input, not the policy.
	if err != nil && strings.Contains(err.Error(), "invalid signature") {
		return nil
	}
	return err
}

func ed25519GenerateCustomReader() error {
	_, _, err := ed25519.GenerateKey(customReader())
	return err
}

func ecdhGenerate() error {
	_, err := ecdh.P256().GenerateKey(rand.Reader)
	return err
}

func ecdhSharedSecret() error {
	c := ecdh.P384()
	k, err := c.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	peer, err := c.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	_, err = k.ECDH(peer.PublicKey())
	return err
}

func shake() error {
	sha3.SumSHAKE128([]byte("message"), 32)
	h := sha3.NewCSHAKE256([]byte("fn"), []byte("custom"))
	h.Write([]byte("message"))
	out := make([]byte, 64)
	_, err := h.Read(out)
	return err
}

func ecdhGenerateCustomReader() error {
	_, err := ecdh.P256().GenerateKey(customReader())
	return err
}
