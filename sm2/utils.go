package sm2

import (
	"encoding/asn1"
	"math/big"
)

// Decompress recovers a PublicKey from its compressed representation
// (prefix byte = 0x02/0x03 with the least significant bit of Y, followed by
// the X coordinate). The SM2 domain parameters are hardcoded because the
// emmansun curve's Params() does not expose the field a.
var (
	sm2P, _ = new(big.Int).SetString("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF", 16)
	sm2A, _ = new(big.Int).SetString("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC", 16)
	sm2B, _ = new(big.Int).SetString("28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93", 16)
)

func Decompress(a []byte) *PublicKey {
	if len(a) < 1 {
		return nil
	}
	x := new(big.Int).SetBytes(a[1:])

	// y^2 = x^3 + a*x + b (mod p)
	x3 := new(big.Int).Exp(x, big.NewInt(3), sm2P)
	ax := new(big.Int).Mul(sm2A, x)
	ax.Mod(ax, sm2P)
	y2 := new(big.Int).Add(x3, ax)
	y2.Add(y2, sm2B)
	y2.Mod(y2, sm2P)

	y := new(big.Int).ModSqrt(y2, sm2P)
	if y == nil {
		return nil
	}
	// a[0] is 0x02 (Y even) or 0x03 (Y odd); y was computed as the principal
	// square root, so flip it to the correct branch if needed.
	if byte(y.Bit(0)) != (a[0] & 0x01) {
		y.Sub(sm2P, y)
	}
	curve := P256Sm2()
	if !curve.IsOnCurve(x, y) {
		return nil
	}
	return &PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}
}

// Compress returns the compressed representation of a PublicKey
// (prefix byte = least significant bit of Y, followed by the X coordinate).
func Compress(a *PublicKey) []byte {
	buf := []byte{}
	yp := getLastBit(a.Y)
	buf = append(buf, a.X.Bytes()...)
	if n := len(a.X.Bytes()); n < 32 {
		buf = append(zeroByteSlice()[:(32-n)], buf...)
	}
	buf = append([]byte{byte(yp)}, buf...)
	return buf
}

// SignDigitToSignData marshals (r, s) into an ASN.1 SM2 signature.
func SignDigitToSignData(r, s *big.Int) ([]byte, error) {
	return asn1.Marshal(sm2Signature{r, s})
}

// SignDataToSignDigit unmarshals an ASN.1 SM2 signature into (r, s).
func SignDataToSignDigit(sign []byte) (*big.Int, *big.Int, error) {
	var sm2Sign sm2Signature

	_, err := asn1.Unmarshal(sign, &sm2Sign)
	if err != nil {
		return nil, nil, err
	}
	return sm2Sign.R, sm2Sign.S, nil
}
