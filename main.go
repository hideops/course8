package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Println("go run . server | client")
		return
	}
	switch os.Args[1] {
	case "server":
		if e := runServer(); e != nil {
			fmt.Println(e)
		}
	case "client":
		runClient()
	default:
		fmt.Println("АААААААААААААААААААУкажите server или client")
	}
}
