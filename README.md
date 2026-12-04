# terraform-provider-crypto-bin-2-pem

A conversion-only Terraform provider. It does not connect to Vault: use the
HashiCorp Vault provider to export Transit key material and pass its Base64
values into this provider.

## Supported input types

Asymmetric: `rsa-2048`, `rsa-3072`, `rsa-4096`, `ecdsa-p256`, `ecdsa-p384`,
`ecdsa-p521`, `ed25519`.

Symmetric: `aes128-gcm96`, `aes256-gcm96`, `aes128-cbc`, `aes256-cbc`,
`aes128-cmac`, `aes192-cmac`, `aes256-cmac`, `chacha20-poly1305`, `hmac`.

Output formats: `pem`, `base64`, `hex`. PEM is asymmetric-only. Base64 and
hex encode DER for asymmetric keys and raw key bytes for symmetric keys.

## Security

The converter uses memory only; it creates no files and invokes no external
programs. Inputs and outputs are marked sensitive. Use the ephemeral resource
with Terraform >= 1.10 and a write-only destination such as Vault KV v2
`data_json_wo` (Terraform >= 1.11) to keep the key material out of plan/state.

Ephemeral values can only flow into Terraform contexts that accept ephemeral
values. Do not copy them into ordinary locals, outputs, or normal resource
arguments.

## Build

```sh
go mod tidy
go test ./...
go build -o terraform-provider-crypto-bin-2-pem .
```

Install the binary using Terraform's dev_overrides or publish it to a private
Terraform provider registry.
