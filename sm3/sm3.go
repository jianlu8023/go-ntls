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

// Package sm3 implements the SM3 cryptographic hash algorithm.
//
// This is a thin wrapper around github.com/emmansun/gmsm/sm3 so that the rest
// of the go-ntls codebase can keep using the historical sm3.New()/sm3.Sm3Sum()
// API while the actual implementation comes from the maintained emmansun/gmsm
// library (which provides optimized, Go 1.22 compatible SM3).
package sm3

import (
	"hash"

	gmsm3 "github.com/emmansun/gmsm/sm3"
)

const (
	// Size is the number of bytes Sum will return.
	Size = 32
	// BlockSize is the underlying block size.
	BlockSize = 64
)

// New creates and returns a new SM3 hash.Hash instance.
func New() hash.Hash {
	return gmsm3.New()
}

// Sm3Sum returns the SM3 digest of data.
func Sm3Sum(data []byte) []byte {
	s := gmsm3.Sum(data)
	return s[:]
}
