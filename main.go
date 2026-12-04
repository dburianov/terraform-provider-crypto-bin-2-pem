package main

import (
	"context"
	"flag"
	"log"

	"github.com/dburianov/terraform-provider-crypto-bin-2-pem/internal/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
)

var version = "0.0.1"

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "enable provider debug mode")
	flag.Parse()

	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/dburianov/crypto-bin-2-pem",
		Debug:   debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
