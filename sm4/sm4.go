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

// Package sm4 implements the SM4 symmetric encryption algorithm.
//
// The block cipher core is provided by github.com/emmansun/gmsm/sm4 (the
// maintained, Go 1.22 compatible, optimized implementation). The higher level
// modes (CBC/ECB/CFB/OFB/GCM) keep the historical go-ntls API.
package sm4

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"strconv"

	gmsm4 "github.com/emmansun/gmsm/sm4"
)

const BlockSize = 16

var IV = make([]byte, BlockSize)

// SM4Key represents an SM4 key (byte slice).
type SM4Key []byte

// Sm4Cipher implements crypto/cipher.Block, backed by emmansun/gmsm/sm4.
type Sm4Cipher struct {
	block cipher.Block
}

// NewCipher creates and returns a new cipher.Block.
func NewCipher(key []byte) (cipher.Block, error) {
	if len(key) != BlockSize {
		return nil, errors.New("SM4: invalid key size " + strconv.Itoa(len(key)))
	}
	b, err := gmsm4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &Sm4Cipher{block: b}, nil
}

// BlockSize returns the SM4 block size (16 bytes).
func (c *Sm4Cipher) BlockSize() int { return BlockSize }

// Encrypt encrypts a block from src to dst.
func (c *Sm4Cipher) Encrypt(dst, src []byte) { c.block.Encrypt(dst, src) }

// Decrypt decrypts a block from src to dst.
func (c *Sm4Cipher) Decrypt(dst, src []byte) { c.block.Decrypt(dst, src) }

func xor(in, iv []byte) (out []byte) {
	if len(in) != len(iv) {
		return nil
	}

	out = make([]byte, len(in))
	for i := 0; i < len(in); i++ {
		out[i] = in[i] ^ iv[i]
	}
	return
}

func pkcs7Padding(src []byte) []byte {
	padding := BlockSize - len(src)%BlockSize
	padtext := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(src, padtext...)
}

func pkcs7UnPadding(src []byte) ([]byte, error) {
	length := len(src)
	unpadding := int(src[length-1])
	if unpadding > BlockSize || unpadding == 0 {
		return nil, errors.New("Invalid pkcs7 padding (unpadding > BlockSize || unpadding == 0)")
	}

	pad := src[len(src)-unpadding:]
	for i := 0; i < unpadding; i++ {
		if pad[i] != byte(unpadding) {
			return nil, errors.New("Invalid pkcs7 padding (pad[i] != unpadding)")
		}
	}

	return src[:(length - unpadding)], nil
}

// SetIV sets the package level IV used by the CBC/CFB/OFB helpers.
func SetIV(iv []byte) error {
	if len(iv) != BlockSize {
		return errors.New("SM4: invalid iv size")
	}
	IV = iv
	return nil
}

// Sm4Cbc encrypts (mode=true) or decrypts (mode=false) data with SM4 in CBC mode.
func Sm4Cbc(key []byte, in []byte, mode bool) (out []byte, err error) {
	if len(key) != BlockSize {
		return nil, errors.New("SM4: invalid key size " + strconv.Itoa(len(key)))
	}
	var inData []byte
	if mode {
		inData = pkcs7Padding(in)
	} else {
		inData = in
	}
	iv := make([]byte, BlockSize)
	copy(iv, IV)
	out = make([]byte, len(inData))
	c, err := NewCipher(key)
	if err != nil {
		panic(err)
	}
	if mode {
		for i := 0; i < len(inData)/16; i++ {
			in_tmp := xor(inData[i*16:i*16+16], iv)
			out_tmp := make([]byte, 16)
			c.Encrypt(out_tmp, in_tmp)
			copy(out[i*16:i*16+16], out_tmp)
			iv = out_tmp
		}
	} else {
		for i := 0; i < len(inData)/16; i++ {
			in_tmp := inData[i*16 : i*16+16]
			out_tmp := make([]byte, 16)
			c.Decrypt(out_tmp, in_tmp)
			out_tmp = xor(out_tmp, iv)
			copy(out[i*16:i*16+16], out_tmp)
			iv = in_tmp
		}
		out, _ = pkcs7UnPadding(out)
	}

	return out, nil
}

// Sm4Ecb encrypts (mode=true) or decrypts (mode=false) data with SM4 in ECB mode.
func Sm4Ecb(key []byte, in []byte, mode bool) (out []byte, err error) {
	if len(key) != BlockSize {
		return nil, errors.New("SM4: invalid key size " + strconv.Itoa(len(key)))
	}
	var inData []byte
	if mode {
		inData = pkcs7Padding(in)
	} else {
		inData = in
	}
	out = make([]byte, len(inData))
	c, err := NewCipher(key)
	if err != nil {
		panic(err)
	}
	if mode {
		for i := 0; i < len(inData)/16; i++ {
			in_tmp := inData[i*16 : i*16+16]
			out_tmp := make([]byte, 16)
			c.Encrypt(out_tmp, in_tmp)
			copy(out[i*16:i*16+16], out_tmp)
		}
	} else {
		for i := 0; i < len(inData)/16; i++ {
			in_tmp := inData[i*16 : i*16+16]
			out_tmp := make([]byte, 16)
			c.Decrypt(out_tmp, in_tmp)
			copy(out[i*16:i*16+16], out_tmp)
		}
		out, _ = pkcs7UnPadding(out)
	}

	return out, nil
}

// Sm4CFB encrypts (mode=true) or decrypts (mode=false) data with SM4 in CFB mode.
func Sm4CFB(key []byte, in []byte, mode bool) (out []byte, err error) {
	if len(key) != BlockSize {
		return nil, errors.New("SM4: invalid key size " + strconv.Itoa(len(key)))
	}
	var inData []byte
	if mode {
		inData = pkcs7Padding(in)
	} else {
		inData = in
	}

	out = make([]byte, len(inData))
	c, err := NewCipher(key)
	if err != nil {
		panic(err)
	}

	K := make([]byte, BlockSize)
	cipherBlock := make([]byte, BlockSize)
	plainBlock := make([]byte, BlockSize)
	if mode { //加密
		for i := 0; i < len(inData)/16; i++ {
			if i == 0 {
				c.Encrypt(K, IV)
				cipherBlock = xor(K[:BlockSize], inData[i*16:i*16+16])
				copy(out[i*16:i*16+16], cipherBlock)
				continue
			}
			c.Encrypt(K, cipherBlock)
			cipherBlock = xor(K[:BlockSize], inData[i*16:i*16+16])
			copy(out[i*16:i*16+16], cipherBlock)
		}

	} else { //解密
		var i int = 0
		for ; i < len(inData)/16; i++ {
			if i == 0 {
				c.Encrypt(K, IV)                                      //这里是加密，而不是调用解密方法Decrypt
				plainBlock = xor(K[:BlockSize], inData[i*16:i*16+16]) //获取明文分组
				copy(out[i*16:i*16+16], plainBlock)
				continue
			}
			c.Encrypt(K, inData[(i-1)*16:(i-1)*16+16])
			plainBlock = xor(K[:BlockSize], inData[i*16:i*16+16]) //获取明文分组
			copy(out[i*16:i*16+16], plainBlock)

		}

		out, _ = pkcs7UnPadding(out)
	}

	return out, nil
}

// Sm4OFB encrypts (mode=true) or decrypts (mode=false) data with SM4 in OFB mode.
func Sm4OFB(key []byte, in []byte, mode bool) (out []byte, err error) {
	if len(key) != BlockSize {
		return nil, errors.New("SM4: invalid key size " + strconv.Itoa(len(key)))
	}
	var inData []byte
	if mode {
		inData = pkcs7Padding(in)
	} else {
		inData = in
	}

	out = make([]byte, len(inData))
	c, err := NewCipher(key)
	if err != nil {
		panic(err)
	}

	K := make([]byte, BlockSize)
	cipherBlock := make([]byte, BlockSize)
	plainBlock := make([]byte, BlockSize)
	shiftIV := make([]byte, BlockSize)
	if mode { //加密
		for i := 0; i < len(inData)/16; i++ {
			if i == 0 {
				c.Encrypt(K, IV)
				cipherBlock = xor(K[:BlockSize], inData[i*16:i*16+16])
				copy(out[i*16:i*16+16], cipherBlock)
				copy(shiftIV, K[:BlockSize])
				continue
			}
			c.Encrypt(K, shiftIV)
			cipherBlock = xor(K[:BlockSize], inData[i*16:i*16+16])
			copy(out[i*16:i*16+16], cipherBlock)
			copy(shiftIV, K[:BlockSize])
		}

	} else { //解密
		for i := 0; i < len(inData)/16; i++ {
			if i == 0 {
				c.Encrypt(K, IV)                                      //这里是加密，而不是调用解密方法Decrypt
				plainBlock = xor(K[:BlockSize], inData[i*16:i*16+16]) //获取明文分组
				copy(out[i*16:i*16+16], plainBlock)
				copy(shiftIV, K[:BlockSize])
				continue
			}
			c.Encrypt(K, shiftIV)
			plainBlock = xor(K[:BlockSize], inData[i*16:i*16+16]) //获取明文分组
			copy(out[i*16:i*16+16], plainBlock)
			copy(shiftIV, K[:BlockSize])
		}
		out, _ = pkcs7UnPadding(out)
	}

	return out, nil
}
