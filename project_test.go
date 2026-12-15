package main

import (
	"bytes"
	"encoding/hex"
	"net/http/httptest"
	"testing"
)

func TestCamellia(t *testing.T) {
	p, _ := hex.DecodeString("0123456789abcdeffedcba9876543210")
	for i, w := range []string{"67673138549669730857065648eabe43", "b4993401b3e996f84ee5cee7d79b09b9", "9acc237dff16d76c20ef7c919e3a7509"} {
		k, _ := hex.DecodeString("0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff")
		c, _ := NewCamellia(k[:16+8*i])
		b := make([]byte, 16)
		c.Encrypt(b, p)
		if hex.EncodeToString(b) != w {
			t.Fatal(i)
		}
		c.Decrypt(b, b)
		if !bytes.Equal(b, p) {
			t.Fatal("decrypt")
		}
	}
}
func TestProject(t *testing.T) {
	s, e := newServer(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(s)
	defer srv.Close()
	call := func(action string, q request) response {
		r, e := send(srv.URL, action, q)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	q := request{Login: "alice", Password: "password123"}
	call("register", q)
	q.Token = call("login", q).Token
	for _, alg := range []string{"1", "2"} {
		a, e := fileCipher(alg, "00000000000000000000000000000000")
		if e != nil {
			t.Fatal(e)
		}
		p := []byte("hello world")
		q.Name = "test" + alg
		q.Data, e = encryptFile(a, p)
		if e != nil {
			t.Fatal(e)
		}
		call("upload", q)
		if len(call("list", q).Files) != 1 {
			t.Fatal("list")
		}
		b, e := decryptFile(a, call("download", q).Data)
		if e != nil || !bytes.Equal(b, p) {
			t.Fatal("download")
		}
		call("delete", q)
	}
	if _, e := send(srv.URL, "list", request{}); e == nil {
		t.Fatal("unauthorized")
	}
}
