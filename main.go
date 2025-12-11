package main

import (
	"cp-vault-api/api"
	_ "cp-vault-api/docs"
)

func main() {
	println("Let's start to vault API")
	api.ProcessREST()
}
