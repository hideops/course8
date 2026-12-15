package main

import (
	"bytes"
	"encoding/hex"
	"net/http/httptest"
	"sync"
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
		files := call("list", q).Files
		if len(files) != 1 || files[0].Path != "/files/616c696365/"+q.Name || files[0].Size != int64(len(q.Data)) {
			t.Fatal("list")
		}
		q.Name = files[0].Path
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

func TestParallelPaths(t *testing.T) {
	s, e := newServer(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	s.Tokens["a"] = "alice"
	s.Tokens["b"] = "bob"
	var wg sync.WaitGroup
	for _, token := range []string{"a", "b"} {
		wg.Add(1)
		go func(token string) {
			defer wg.Done()
			if _, e := s.handle("upload", request{Token: token, Name: "test.txt", Data: []byte(token)}); e != nil {
				t.Error(e)
			}
		}(token)
	}
	wg.Wait()
	for _, action := range []string{"download", "delete"} {
		if _, e := s.handle(action, request{Token: "b", Name: "/files/616c696365/test.txt"}); e == nil {
			t.Fatal("foreign path accepted")
		}
	}
	r, e := s.handle("download", request{Token: "a", Name: "/files/616c696365/test.txt"})
	if e != nil || string(r.Data) != "a" {
		t.Fatal("own file")
	}
}
