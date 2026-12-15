package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type account struct{ Salt, Hash string }

type request struct {
	Login, Password, Token, Name string
	Data                         []byte
}

type fileInfo struct {
	Path string
	Size int64
}

type response struct {
	Error, Token string
	Files        []fileInfo
	Data         []byte
}

type server struct {
	mu        sync.Mutex
	fileLocks sync.Map
	Users     map[string]account
	Tokens    map[string]string
	root      string
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	_, e := rand.Read(b)
	return hex.EncodeToString(b), e
}

func passwordHash(password, salt string) string {
	key := []byte(password)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(salt))
	m.Write([]byte{0, 0, 0, 1})
	u := m.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < 600000; i++ {
		m.Reset()
		m.Write(u)
		u = m.Sum(u[:0])
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return hex.EncodeToString(out)
}

func validName(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\\x00") && filepath.Base(s) == s
}

func (s *server) handle(action string, q request) (r response, e error) {
	switch action {
	case "register":
		if !validName(q.Login) || len(q.Password) < 8 {
			return r, errors.New("логин и пароль от 8 символов")
		}
		salt, e := randomHex(16)
		if e != nil {
			return r, e
		}
		hash := passwordHash(q.Password, salt)
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.Users[q.Login]; ok {
			return r, errors.New("логин занят")
		}
		s.Users[q.Login] = account{salt, hash}
		b, e := json.Marshal(s.Users)
		if e == nil {
			e = os.WriteFile(filepath.Join(s.root, "users.tmp"), b, 0600)
		}
		if e == nil {
			e = os.Rename(filepath.Join(s.root, "users.tmp"), filepath.Join(s.root, "users.json"))
		}
		if e != nil {
			delete(s.Users, q.Login)
		}
		return r, e
	case "login":
		s.mu.Lock()
		u, ok := s.Users[q.Login]
		s.mu.Unlock()
		if !ok || !hmac.Equal([]byte(u.Hash), []byte(passwordHash(q.Password, u.Salt))) {
			return r, errors.New("неверный логин или пароль")
		}
		r.Token, e = randomHex(32)
		if e == nil {
			s.mu.Lock()
			s.Tokens[r.Token] = q.Login
			s.mu.Unlock()
		}
		return r, e
	}
	s.mu.Lock()
	login, ok := s.Tokens[q.Token]
	s.mu.Unlock()
	if !ok {
		return r, errors.New("нужна авторизация")
	}
	prefix := "/files/" + hex.EncodeToString([]byte(login)) + "/"
	dir := filepath.Join(s.root, "files", hex.EncodeToString([]byte(login)))
	lock, _ := s.fileLocks.LoadOrStore(login, &sync.Mutex{})
	m := lock.(*sync.Mutex)
	m.Lock()
	defer m.Unlock()
	if e = os.MkdirAll(dir, 0700); e != nil {
		return r, e
	}
	if action == "list" {
		entries, e := os.ReadDir(dir)
		if e != nil {
			return r, e
		}
		for _, f := range entries {
			if !f.Type().IsRegular() {
				continue
			}
			info, e := f.Info()
			if e != nil {
				return r, e
			}
			r.Files = append(r.Files, fileInfo{prefix + f.Name(), info.Size()})
		}
		return r, nil
	}
	if strings.HasPrefix(q.Name, prefix) {
		q.Name = strings.TrimPrefix(q.Name, prefix)
	}
	if !validName(q.Name) {
		return r, errors.New("недопустимое имя файла")
	}
	p := filepath.Join(dir, q.Name)
	switch action {
	case "upload":
		f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return r, e
		}
		_, e = f.Write(q.Data)
		ce := f.Close()
		if e == nil {
			e = ce
		}
		if e != nil {
			os.Remove(p)
		}
		return r, e
	case "download":
		r.Data, e = os.ReadFile(p)
		return r, e
	case "delete":
		return r, os.Remove(p)
	}
	return r, errors.New("неизвестная операция")
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var q request
	var out response
	if r.Method != "POST" {
		out.Error = "требуется POST"
	} else if e := json.NewDecoder(http.MaxBytesReader(w, r.Body, 80<<20)).Decode(&q); e != nil {
		out.Error = e.Error()
	} else {
		var e error
		out, e = s.handle(strings.TrimPrefix(r.URL.Path, "/"), q)
		if e != nil {
			out.Error = e.Error()
		}
	}
	if out.Error != "" {
		w.WriteHeader(400)
	}
	json.NewEncoder(w).Encode(out)
}

func newServer(root string) (*server, error) {
	s := &server{Users: map[string]account{}, Tokens: map[string]string{}, root: root}
	if e := os.MkdirAll(root, 0700); e != nil {
		return nil, e
	}
	b, e := os.ReadFile(filepath.Join(root, "users.json"))
	if e == nil {
		e = json.Unmarshal(b, &s.Users)
	} else if os.IsNotExist(e) {
		e = nil
	}
	return s, e
}

func runServer() error {
	s, e := newServer("data")
	if e != nil {
		return e
	}
	fmt.Println("Сервер: http://127.0.0.1:8080")
	return http.ListenAndServe("127.0.0.1:8080", s)
}
