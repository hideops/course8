package main

import (
	"encoding/hex"
	"testing"
)

func TestTwofish(t *testing.T) {
	for i, w := range []string{"9f589f5cf6122c32b6bfec2f2ae8c35a", "efa71f788965bd4453f860178fc19101", "57ff739d4dc92c1bd7fc01700cc8216f"} {
		c, _ := NewTwofish(make([]byte, 16+8*i))
		b := make([]byte, 16)
		c.Encrypt(b, b)
		if hex.EncodeToString(b) != w {
			t.Fatalf("%d %x", i, b)
		}
		c.Decrypt(b, b)
		if hex.EncodeToString(b) != "00000000000000000000000000000000" {
			t.Fatal("decrypt")
		}
	}
}
