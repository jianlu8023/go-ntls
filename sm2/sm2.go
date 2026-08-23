/*
Copyright Suzhou Tongji Fintech Research Institute 2017 All Rights Reserved.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package sm2 implements the SM2 elliptic curve public key cryptography
// algorithm (digital signature, public key encryption and key exchange).
//
// The cryptographic primitives are delegated to the maintained, Go 1.22
// compatible github.com/emmansun/gmsm/sm2 library, while the historical
// go-ntls API (PublicKey/PrivateKey types, constants and function/method
// signatures) is preserved so that gmtls/x509/pkcs12 keep working unchanged.
package sm2

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"github.com/jianlu8023/go-ntls/sm3"
	"io"
	"math/big"
	"sync"

	gmsm2 "github.com/emmansun/gmsm/sm2"
)

var (
	default_uid = []byte{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38}
	C1C3C2      = 0
	C1C2C3      = 1
)

// PublicKey represents an SM2 public key. It keeps the historical go-ntls
// shape (elliptic.Curve + X + Y) so existing callers keep working.
type PublicKey struct {
	elliptic.Curve
	X, Y *big.Int
}

// PrivateKey represents an SM2 private key.
type PrivateKey struct {
	PublicKey
	D *big.Int
}

type sm2Signature struct {
	R, S *big.Int
}
type sm2Cipher struct {
	XCoordinate *big.Int
	YCoordinate *big.Int
	HASH        []byte
	CipherText  []byte
}

// p256Sm2 is the singleton SM2 curve instance, backed by emmansun/gmsm.
var (
	p256Sm2Once sync.Once
	p256Sm2     elliptic.Curve
)

// P256Sm2 returns the SM2 elliptic curve (emmansun/gmsm implementation).
func P256Sm2() elliptic.Curve {
	p256Sm2Once.Do(func() {
		p256Sm2 = gmsm2.P256()
	})
	return p256Sm2
}

// toECDSA converts a go-ntls PublicKey into a standard *ecdsa.PublicKey.
func toECDSA(pub *PublicKey) *ecdsa.PublicKey {
	return &ecdsa.PublicKey{Curve: P256Sm2(), X: pub.X, Y: pub.Y}
}

// toECDSAPriv converts a go-ntls PrivateKey into a standard *ecdsa.PrivateKey
// backed by the emmansun SM2 curve, reconstructed from the private scalar D.
func toECDSAPriv(priv *PrivateKey) *ecdsa.PrivateKey {
	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: P256Sm2(), X: new(big.Int).Set(priv.X), Y: new(big.Int).Set(priv.Y)},
		D:         new(big.Int).Set(priv.D),
	}
}

// toEmPriv converts a go-ntls PrivateKey into an emmansun *sm2.PrivateKey
// (needed by emmansun's Decrypt/DecryptASN1 which require their own type).
func toEmPriv(priv *PrivateKey) (*gmsm2.PrivateKey, error) {
	return gmsm2.NewPrivateKeyFromInt(new(big.Int).Set(priv.D))
}

// encryptOpts returns the emmansun encrypter options matching the historical
// mode (0=C1C3C2, 1=C1C2C3). The emmansun splicing-order type is unexported, so
// we pass the exported constants directly.
func encryptOpts(mode int) *gmsm2.EncrypterOpts {
	if mode == C1C2C3 {
		return gmsm2.NewPlainEncrypterOpts(gmsm2.MarshalUncompressed, gmsm2.C1C2C3)
	}
	return gmsm2.NewPlainEncrypterOpts(gmsm2.MarshalUncompressed, gmsm2.C1C3C2)
}

// decryptOpts returns the emmansun decrypter options matching the historical
// mode (0=C1C3C2, 1=C1C2C3).
func decryptOpts(mode int) *gmsm2.DecrypterOpts {
	if mode == C1C2C3 {
		return gmsm2.NewPlainDecrypterOpts(gmsm2.C1C2C3)
	}
	return gmsm2.NewPlainDecrypterOpts(gmsm2.C1C3C2)
}

// The SM2 private key contains the public key.
func (priv *PrivateKey) Public() crypto.PublicKey {
	return &priv.PublicKey
}

var errZeroParam = errors.New("zero parameter")
var one = new(big.Int).SetInt64(1)
var two = new(big.Int).SetInt64(2)

// Sign implements crypto.Signer, producing an ASN.1 encoded SM2 signature.
func (priv *PrivateKey) Sign(random io.Reader, msg []byte, signer crypto.SignerOpts) ([]byte, error) {
	r, s, err := Sm2Sign(priv, msg, nil, random)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(sm2Signature{r, s})
}

// Verify verifies an ASN.1 encoded SM2 signature over msg.
func (pub *PublicKey) Verify(msg []byte, sign []byte) bool {
	var sm2Sign sm2Signature
	_, err := asn1.Unmarshal(sign, &sm2Sign)
	if err != nil {
		return false
	}
	return Sm2Verify(pub, msg, default_uid, sm2Sign.R, sm2Sign.S)
}

// Sm3Digest returns ZA||msg hashed with SM3 (the e value used for signing).
func (pub *PublicKey) Sm3Digest(msg, uid []byte) ([]byte, error) {
	if len(uid) == 0 {
		uid = default_uid
	}
	return gmsm2.CalculateSM2Hash(toECDSA(pub), msg, uid)
}

// EncryptAsn1 encrypts data and returns the ASN.1 encoded ciphertext.
func (pub *PublicKey) EncryptAsn1(data []byte, random io.Reader) ([]byte, error) {
	return gmsm2.EncryptASN1(random, toECDSA(pub), data)
}

// DecryptAsn1 decrypts an ASN.1 encoded ciphertext.
func (priv *PrivateKey) DecryptAsn1(data []byte) ([]byte, error) {
	return DecryptAsn1(priv, data)
}

// KeyExchangeB is the second step of SM2 key exchange, called by party B,
// returning the shared secret k.
func KeyExchangeB(klen int, ida, idb []byte, priB *PrivateKey, pubA *PublicKey, rpri *PrivateKey, rpubA *PublicKey) (k, s1, s2 []byte, err error) {
	return keyExchange(klen, ida, idb, priB, pubA, rpri, rpubA, false)
}

// KeyExchangeA is the second step of SM2 key exchange, called by party A,
// returning the shared secret k.
func KeyExchangeA(klen int, ida, idb []byte, priA *PrivateKey, pubB *PublicKey, rpri *PrivateKey, rpubB *PublicKey) (k, s1, s2 []byte, err error) {
	return keyExchange(klen, ida, idb, priA, pubB, rpri, rpubB, true)
}

// Sm2Sign produces an SM2 signature (r, s) over msg using uid as the identity.
func Sm2Sign(priv *PrivateKey, msg, uid []byte, random io.Reader) (r, s *big.Int, err error) {
	if len(uid) == 0 {
		uid = default_uid
	}
	return gmsm2.SignWithSM2(random, toECDSAPriv(priv), uid, msg)
}

// Sm2Verify verifies an SM2 signature (r, s) over msg using uid as the identity.
func Sm2Verify(pub *PublicKey, msg, uid []byte, r, s *big.Int) bool {
	if len(uid) == 0 {
		uid = default_uid
	}
	return gmsm2.VerifyWithSM2(toECDSA(pub), uid, msg, r, s)
}

// Verify verifies a precomputed SM2 signature (r, s) over the hash.
func Verify(pub *PublicKey, hash []byte, r, s *big.Int) bool {
	return gmsm2.Verify(toECDSA(pub), hash, r, s)
}

// Encrypt encrypts data with the public key using the given splicing order.
// The returned plaintext ciphertext starts with the uncompressed point prefix
// 0x04 (same layout as the historical go-ntls implementation).
func Encrypt(pub *PublicKey, data []byte, random io.Reader, mode int) ([]byte, error) {
	return gmsm2.Encrypt(random, toECDSA(pub), data, encryptOpts(mode))
}

// Decrypt decrypts a plaintext (0x04 prefixed) ciphertext using the given
// splicing order.
func Decrypt(priv *PrivateKey, data []byte, mode int) ([]byte, error) {
	emPriv, err := toEmPriv(priv)
	if err != nil {
		return nil, err
	}
	return emPriv.Decrypt(nil, data, decryptOpts(mode))
}

// keyExchange implements the reusable part of the SM2 key exchange algorithm
// (steps two and three). It uses the SM2 curve for the EC operations and the
// emmansun/gmsm backed SM3/KDF/ZA for the hashing.
func keyExchange(klen int, ida, idb []byte, pri *PrivateKey, pub *PublicKey, rpri *PrivateKey, rpub *PublicKey, thisISA bool) (k, s1, s2 []byte, err error) {
	curve := P256Sm2()
	N := curve.Params().N
	x2hat := keXHat(rpri.PublicKey.X)
	x2rb := new(big.Int).Mul(x2hat, rpri.D)
	tbt := new(big.Int).Add(pri.D, x2rb)
	tb := new(big.Int).Mod(tbt, N)
	if !curve.IsOnCurve(rpub.X, rpub.Y) {
		err = errors.New("Ra not on curve")
		return
	}
	x1hat := keXHat(rpub.X)
	ramx1, ramy1 := curve.ScalarMult(rpub.X, rpub.Y, x1hat.Bytes())
	vxt, vyt := curve.Add(pub.X, pub.Y, ramx1, ramy1)

	vx, vy := curve.ScalarMult(vxt, vyt, tb.Bytes())
	pza := pub
	if thisISA {
		pza = &pri.PublicKey
	}
	za, err := ZA(pza, ida)
	if err != nil {
		return
	}
	zero := new(big.Int)
	if vx.Cmp(zero) == 0 || vy.Cmp(zero) == 0 {
		err = errors.New("V is infinite")
	}
	pzb := pub
	if !thisISA {
		pzb = &pri.PublicKey
	}
	zb, err := ZA(pzb, idb)
	k, ok := kdf(klen, vx.Bytes(), vy.Bytes(), za, zb)
	if !ok {
		err = errors.New("kdf: zero key")
		return
	}
	h1 := BytesCombine(vx.Bytes(), za, zb, rpub.X.Bytes(), rpub.Y.Bytes(), rpri.X.Bytes(), rpri.Y.Bytes())
	if !thisISA {
		h1 = BytesCombine(vx.Bytes(), za, zb, rpri.X.Bytes(), rpri.Y.Bytes(), rpub.X.Bytes(), rpub.Y.Bytes())
	}
	hash := sm3.Sm3Sum(h1)
	h2 := BytesCombine([]byte{0x02}, vy.Bytes(), hash)
	S1 := sm3.Sm3Sum(h2)
	h3 := BytesCombine([]byte{0x03}, vy.Bytes(), hash)
	S2 := sm3.Sm3Sum(h3)
	return k, S1, S2, nil
}

// msgHash returns the big.Int formed by ZA||msg hashed with SM3.
func msgHash(za, msg []byte) (*big.Int, error) {
	e := sm3.New()
	e.Write(za)
	e.Write(msg)
	return new(big.Int).SetBytes(e.Sum(nil)), nil
}

// ZA = H256(ENTLA || IDA || a || b || xG || yG || xA || yA)
func ZA(pub *PublicKey, uid []byte) ([]byte, error) {
	if len(uid) >= 8192 {
		return []byte{}, errors.New("SM2: uid too large")
	}
	return gmsm2.CalculateZA(toECDSA(pub), uid)
}

// 32byte
func zeroByteSlice() []byte {
	return []byte{
		0, 0, 0, 0,
		0, 0, 0, 0,
		0, 0, 0, 0,
		0, 0, 0, 0,
		0, 0, 0, 0,
		0, 0, 0, 0,
		0, 0, 0, 0,
		0, 0, 0, 0,
	}
}

// EncryptAsn1 encrypts data and returns the ASN.1 encoded ciphertext.
func EncryptAsn1(pub *PublicKey, data []byte, rand io.Reader) ([]byte, error) {
	return gmsm2.EncryptASN1(rand, toECDSA(pub), data)
}

// DecryptAsn1 decrypts an ASN.1 encoded ciphertext.
func DecryptAsn1(pub *PrivateKey, data []byte) ([]byte, error) {
	emPriv, err := toEmPriv(pub)
	if err != nil {
		return nil, err
	}
	return gmsm2.Decrypt(emPriv, data)
}

// CipherMarshal converts a plaintext (0x04 prefixed) ciphertext into its
// ASN.1 DER encoding.
func CipherMarshal(data []byte) ([]byte, error) {
	data = data[1:]
	x := new(big.Int).SetBytes(data[:32])
	y := new(big.Int).SetBytes(data[32:64])
	hash := data[64:96]
	cipherText := data[96:]
	return asn1.Marshal(sm2Cipher{x, y, hash, cipherText})
}

// CipherUnmarshal converts an ASN.1 DER encoded ciphertext into the plaintext
// (0x04 prefixed) layout.
func CipherUnmarshal(data []byte) ([]byte, error) {
	var cipher sm2Cipher
	_, err := asn1.Unmarshal(data, &cipher)
	if err != nil {
		return nil, err
	}
	x := cipher.XCoordinate.Bytes()
	y := cipher.YCoordinate.Bytes()
	hash := cipher.HASH
	if err != nil {
		return nil, err
	}
	cipherText := cipher.CipherText
	if err != nil {
		return nil, err
	}
	if n := len(x); n < 32 {
		x = append(zeroByteSlice()[:32-n], x...)
	}
	if n := len(y); n < 32 {
		y = append(zeroByteSlice()[:32-n], y...)
	}
	c := []byte{}
	c = append(c, x...) // x分量
	c = append(c, y...) // y分
	c = append(c, hash...)
	c = append(c, cipherText...)
	return append([]byte{0x04}, c...), nil
}

// keXHat computes x = 2^w + (x & (2^w-1)), a helper for key exchange.
func keXHat(x *big.Int) (xul *big.Int) {
	buf := x.Bytes()
	for i := 0; i < len(buf)-16; i++ {
		buf[i] = 0
	}
	if len(buf) >= 16 {
		c := buf[len(buf)-16]
		buf[len(buf)-16] = c & 0x7f
	}

	r := new(big.Int).SetBytes(buf)
	_2w := new(big.Int).SetBytes([]byte{
		0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	return r.Add(r, _2w)
}

// BytesCombine concatenates the given byte slices.
func BytesCombine(pBytes ...[]byte) []byte {
	len := len(pBytes)
	s := make([][]byte, len)
	for index := 0; index < len; index++ {
		s[index] = pBytes[index]
	}
	sep := []byte("")
	return bytes.Join(s, sep)
}

func intToBytes(x int) []byte {
	var buf = make([]byte, 4)

	binary.BigEndian.PutUint32(buf, uint32(x))
	return buf
}

// kdf is the SM2 key derivation function.
func kdf(length int, x ...[]byte) ([]byte, bool) {
	var c []byte

	ct := 1
	h := sm3.New()
	for i, j := 0, (length+31)/32; i < j; i++ {
		h.Reset()
		for _, xx := range x {
			h.Write(xx)
		}
		h.Write(intToBytes(ct))
		hash := h.Sum(nil)
		if i+1 == j && length%32 != 0 {
			c = append(c, hash[:length%32]...)
		} else {
			c = append(c, hash...)
		}
		ct++
	}
	for i := 0; i < length; i++ {
		if c[i] != 0 {
			return c, true
		}
	}
	return c, false
}

func randFieldElement(c elliptic.Curve, random io.Reader) (k *big.Int, err error) {
	if random == nil {
		random = rand.Reader // If there is no external trusted random source,please use rand.Reader to instead of it.
	}
	params := c.Params()
	b := make([]byte, params.BitSize/8+8)
	_, err = io.ReadFull(random, b)
	if err != nil {
		return
	}
	k = new(big.Int).SetBytes(b)
	n := new(big.Int).Sub(params.N, one)
	k.Mod(k, n)
	k.Add(k, one)
	return
}

// GenerateKey generates a new SM2 private key.
func GenerateKey(random io.Reader) (*PrivateKey, error) {
	if random == nil {
		random = rand.Reader // If there is no external trusted random source,please use rand.Reader to instead of it.
	}
	ek, err := gmsm2.GenerateKey(random)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{
		PublicKey: PublicKey{Curve: P256Sm2(), X: new(big.Int).Set(ek.X), Y: new(big.Int).Set(ek.Y)},
		D:         new(big.Int).Set(ek.D),
	}, nil
}

type zr struct {
	io.Reader
}

func (z *zr) Read(dst []byte) (n int, err error) {
	for i := range dst {
		dst[i] = 0
	}
	return len(dst), nil
}

var zeroReader = &zr{}

func getLastBit(a *big.Int) uint {
	return a.Bit(0)
}

// Decrypt implements crypto.Decrypter, decrypting a C1C3C2 plaintext ciphertext.
func (priv *PrivateKey) Decrypt(_ io.Reader, msg []byte, _ crypto.DecrypterOpts) (plaintext []byte, err error) {
	return Decrypt(priv, msg, C1C3C2)
}
