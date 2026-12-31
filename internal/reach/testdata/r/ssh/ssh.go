// Package ssh has golang.org/x/crypto/ssh v0.59.0's algorithm tables: init
// stores each algorithm in a map, drops the names of those it didn't store
// in FIPS 140-3 mode, and only a connection reads the maps for algorithms.
package ssh

import (
	"crypto/fips140"
	"slices"
)

type kexAlgorithm interface{ Client() []byte }

type mlkem struct{}

func (*mlkem) Client() []byte { return x25519() }

func x25519() []byte { return nil }

// ecdh's curve comes from a call, which runs in init.
type ecdh struct{ curve int }

func (*ecdh) Client() []byte { return ecHash() }

func ecHash() []byte { return nil }

func p256() int { return 256 }

type dhGroup struct{}

func (*dhGroup) Client() []byte { return dhSHA1() }

func dhSHA1() []byte { return nil }

type macMode struct {
	new func(key []byte) []byte
}

func hmacSHA256(key []byte) []byte { return key }

type cipherMode struct {
	create func(key []byte) []byte
}

func newGCMCipher(key []byte) []byte { return key }

// streamCipherMode returns a constructor that reads macModes, as ssh's
// does for its CTR ciphers. Only a connection calls it.
func streamCipherMode(skip int) func(key []byte) []byte {
	return func(key []byte) []byte { return macModes["hmac"].new(key[skip:]) }
}

var (
	kexAlgoMap      = map[string]kexAlgorithm{}
	macModes        = map[string]*macMode{}
	cipherModes     = map[string]*cipherMode{}
	defaultKexAlgos = []string{"mlkem", "dh"}
)

func init() {
	kexAlgoMap["mlkem"] = &mlkem{}
	kexAlgoMap["ecdh"] = &ecdh{p256()}
	if fips140.Enabled() {
		defaultKexAlgos = slices.DeleteFunc(defaultKexAlgos, func(algo string) bool {
			_, ok := kexAlgoMap[algo]
			return !ok
		})
		return
	}
	kexAlgoMap["dh"] = &dhGroup{}
}

func init() {
	macModes["hmac"] = &macMode{func(key []byte) []byte {
		return hmacSHA256(key)
	}}
	cipherModes["gcm"] = &cipherMode{newGCMCipher}
	cipherModes["ctr"] = &cipherMode{streamCipherMode(0)}
}

// Config is a connection's configuration.
type Config struct {
	KeyExchanges, MACs, Ciphers []string
}

// SetDefaults drops the algorithms the maps don't have.
func (c *Config) SetDefaults() {
	c.KeyExchanges = slices.DeleteFunc(c.KeyExchanges, func(k string) bool { return kexAlgoMap[k] == nil })
	c.MACs = slices.DeleteFunc(c.MACs, func(m string) bool { return macModes[m] == nil })
	c.Ciphers = slices.DeleteFunc(c.Ciphers, func(n string) bool { return cipherModes[n] == nil })
}

// PublicKey is a parsed key.
type PublicKey interface{ Type() string }

type rsaPublicKey struct{}

func (rsaPublicKey) Type() string { return "ssh-rsa" }

// ParseAuthorizedKey parses a key. It only checks which algorithms the
// maps have, which gets none of them.
func ParseAuthorizedKey([]byte) (PublicKey, error) {
	var c Config
	c.SetDefaults()
	return rsaPublicKey{}, nil
}

// Dial opens a connection with the first of each algorithm.
func Dial(c *Config) []byte {
	c.SetDefaults()
	out := kexAlgoMap[c.KeyExchanges[0]].Client()
	out = append(out, macModes[c.MACs[0]].new(out)...)
	return append(out, cipherModes[c.Ciphers[0]].create(out)...)
}
