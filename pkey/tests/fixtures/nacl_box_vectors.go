// The generator of nacl_box_vectors.txt: golang.org/x/crypto v0.59.0's nacl/box, which nats-server's nkeys uses.
// Each line: private A, public A, private B, public B, nonce, message, box.Seal(message, nonce, public B, private A).
// Run with a go.mod that requires golang.org/x/crypto v0.59.0: go run nacl_box_vectors.go > nacl_box_vectors.txt
//go:build ignore

package main

import (
	"encoding/hex"
	"fmt"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

func fill(seed byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i*7)
	}
	return b
}

func main() {
	for i, n := range []int{0, 1, 15, 16, 31, 32, 33, 63, 64, 65, 200, 1000} {
		var a, b [32]byte
		copy(a[:], fill(byte(1+i), 32))
		copy(b[:], fill(byte(100+i), 32))
		pa, _ := curve25519.X25519(a[:], curve25519.Basepoint)
		pb, _ := curve25519.X25519(b[:], curve25519.Basepoint)
		var pbArr [32]byte
		copy(pbArr[:], pb)
		var nonce [24]byte
		copy(nonce[:], fill(byte(50+i), 24))
		msg := fill(byte(200+i), n)
		sealed := box.Seal(nil, msg, &nonce, &pbArr, &a)
		fmt.Printf("%s %s %s %s %s %s %s\n", hex.EncodeToString(a[:]), hex.EncodeToString(pa), hex.EncodeToString(b[:]), hex.EncodeToString(pb), hex.EncodeToString(nonce[:]), hex.EncodeToString(msg), hex.EncodeToString(sealed))
	}
}
