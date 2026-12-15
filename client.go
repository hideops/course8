package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var httpClient = &http.Client{Timeout: 60 * time.Second}

func send(url, action string, q request) (response, error) {
	var out response
	b, e := json.Marshal(q)
	if e != nil {
		return out, e
	}
	r, e := httpClient.Post(url+"/"+action, "application/json", bytes.NewReader(b))
	if e != nil {
		return out, e
	}
	defer r.Body.Close()
	e = json.NewDecoder(r.Body).Decode(&out)
	if e == nil && out.Error != "" {
		e = errors.New(out.Error)
	}
	return out, e
}

func runClient() {
	in := bufio.NewScanner(os.Stdin)
	read := func(prompt string) string {
		fmt.Print(prompt)
		if !in.Scan() {
			return ""
		}
		return strings.TrimSpace(in.Text())
	}
	url := "http://127.0.0.1:8080"
	token := ""
	var pending sync.WaitGroup
	defer pending.Wait()
	for {
		fmt.Println("\n1. Регистрация\n2. Авторизация\n3. Список файлов\n4. Загрузить файл\n5. Скачать файл\n6. Удалить файл\n7. Дождаться фоновых операций\n0. Выход")
		choice := read("> ")
		if choice == "0" || choice == "" {
			return
		}
		q := request{Token: token}
		action := ""
		var destination, algorithm, key string
		switch choice {
		case "1", "2":
			q.Login = read("Логин: ")
			q.Password = read("Пароль: ")
			action = "register"
			if choice == "2" {
				action = "login"
			}
		case "7":
			pending.Wait()
			fmt.Println("Все фоновые операции завершены")
			continue
		case "3":
			action = "list"
		case "4":
			action = "upload"
			destination = read("Путь к файлу: ")
			q.Name = filepath.Base(destination)
		case "5":
			action = "download"
			q.Name = read("Имя на сервере: ")
			destination = read("Куда сохранить: ")
		case "6":
			action = "delete"
			q.Name = read("Имя файла: ")
		default:
			fmt.Println("Неверный пункт")
			continue
		}
		if choice >= "3" && token == "" {
			fmt.Println("Сначала авторизуйтесь")
			continue
		}
		if choice == "4" || choice == "5" {
			algorithm = read("1 — Camellia, 2 — Twofish: ")
			key = read("Ключ HEX (32, 48 или 64 символа): ")
		}
		type result struct {
			r response
			e error
		}
		done := make(chan result, 1)
		go func() {
			var out response
			var e error
			if action == "upload" || action == "download" {
				a, err := fileCipher(algorithm, key)
				if err != nil {
					done <- result{out, err}
					return
				}
				if action == "upload" {
					q.Data, e = os.ReadFile(destination)
					if e == nil {
						q.Data, e = encryptFile(a, q.Data)
					}
				}
				if e == nil {
					out, e = send(url, action, q)
				}
				if e == nil && action == "download" {
					var plain []byte
					plain, e = decryptFile(a, out.Data)
					if e == nil {
						var f *os.File
						f, e = os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
						if e == nil {
							_, e = f.Write(plain)
							ce := f.Close()
							if e == nil {
								e = ce
							}
							if e != nil {
								os.Remove(destination)
							}
						}
					}
				}
			} else {
				out, e = send(url, action, q)
			}
			done <- result{out, e}
		}()
		finish := func() {
			res := <-done
			if res.e != nil {
				fmt.Println("Ошибка:", res.e)
				return
			}

			if action == "list" {
				fmt.Println("Список файлов:")
				if len(res.r.Files) == 0 {
					fmt.Println("Нет файлов")
				}
				for _, f := range res.r.Files {
					fmt.Printf("%s — %d байт\n", f.Path, f.Size)
				}
			} else {
				name := "Camellia"
				if algorithm == "2" || algorithm == "twofish" {
					name = "Twofish"
				}
				switch action {
				case "register":
					fmt.Println("Регистрация пользователя:", q.Login, "— успешно")
				case "login":
					fmt.Println("Авторизация пользователя:", q.Login, "— успешно")
				case "upload":
					fmt.Println("Алгоритм:", name)
					fmt.Println("Шифрование файла: успешно")
					fmt.Println("Загрузка файла:", q.Name, "— успешно")
				case "download":
					fmt.Println("Алгоритм:", name)
					fmt.Println("Скачивание файла:", q.Name, "— успешно")
					fmt.Println("Дешифрование файла: успешно")
					fmt.Println("Файл сохранён:", destination)
				case "delete":
					fmt.Println("Удаление файла:", q.Name, "— успешно")
				}
			}
		}
		if action == "login" {
			res := <-done
			if res.e != nil {
				fmt.Println("Ошибка:", res.e)
			} else {
				token = res.r.Token
				fmt.Println("Авторизация пользователя:", q.Login, "— успешно")
			}
			continue
		}
		if action == "register" {
			finish()
			continue
		}
		fmt.Println("Запрос запущен в фоне:", action)
		pending.Add(1)
		go func() { defer pending.Done(); finish() }()
	}
}
