// Package xcrypto uses golang.org/x/crypto and third-party cryptography
// modules.
package xcrypto

import (
	protonopenpgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/cloudflare/circl/sign/ed448"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/bn256"
	"golang.org/x/crypto/cast5"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ed25519"
	"golang.org/x/crypto/md4"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/openpgp"
	"golang.org/x/crypto/pkcs12"
	"golang.org/x/crypto/poly1305"
	"golang.org/x/crypto/ripemd160"
	"golang.org/x/crypto/salsa20"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/tea"
	"golang.org/x/crypto/twofish"
	"golang.org/x/crypto/xtea"
	"golang.org/x/crypto/xts"
)

func outside(b []byte) {
	argon2.IDKey(b, b, 1, 1, 1, 1)          // want `argon2.IDKey \(outside-module\): Argon2`
	bcrypt.GenerateFromPassword(b, 10)      // want `bcrypt.GenerateFromPassword \(outside-module\): bcrypt`
	blake2b.Sum256(b)                       // want `blake2b.Sum256 \(outside-module\): BLAKE2b`
	blake2s.Sum256(b)                       // want `blake2s.Sum256 \(outside-module\): BLAKE2s`
	c, _ := blowfish.NewCipher(b)           // want `blowfish.NewCipher \(outside-module\): Blowfish`
	c.Encrypt(b, b)                         // want `\(\*golang.org/x/crypto/blowfish.Cipher\).Encrypt`
	bn256.RandomG1()                        // want `bn256.RandomG1 \(outside-module\): BN256`
	cast5.NewCipher(b)                      // want `cast5.NewCipher \(outside-module\): CAST5`
	chacha20.NewUnauthenticatedCipher(b, b) // want `chacha20.NewUnauthenticatedCipher \(outside-module\): ChaCha20:`
	chacha20poly1305.New(b)                 // want `chacha20poly1305.New \(outside-module\): ChaCha20-Poly1305`
	curve25519.X25519(b, b)                 // want `curve25519.X25519 \(outside-module\): X25519`
	md4.New()                               // want `md4.New \(outside-module\): MD4`
	box.Seal()                              // want `nacl/box.Seal \(outside-module\): NaCl`
	openpgp.Encrypt()                       // want `x/crypto/openpgp.Encrypt \(outside-module\): OpenPGP`
	pkcs12.Decode()                         // want `pkcs12.Decode \(outside-module\): PKCS #12`
	poly1305.Sum()                          // want `poly1305.Sum \(outside-module\): Poly1305`
	ripemd160.New()                         // want `ripemd160.New \(outside-module\): RIPEMD-160`
	salsa20.XORKeyStream()                  // want `salsa20.XORKeyStream \(outside-module\): Salsa20`
	scrypt.Key()                            // want `scrypt.Key \(outside-module\): scrypt`
	tea.NewCipher()                         // want `tea.NewCipher \(outside-module\): TEA`
	twofish.NewCipher()                     // want `twofish.NewCipher \(outside-module\): Twofish`
	xtea.NewCipher()                        // want `xtea.NewCipher \(outside-module\): XTEA`
	xts.NewCipher()                         // want `xts.NewCipher \(outside-module\): XTS`
	protonopenpgp.Encrypt()                 // want `ProtonMail/go-crypto/openpgp.Encrypt \(outside-module\): Part of a third-party`
	ed448.Sign()                            // want `circl/sign/ed448.Sign \(outside-module\): Part of a third-party`
}

// x/crypto/ed25519 forwards to crypto/ed25519 in every version.
func inside() {
	ed25519.Sign()
}
