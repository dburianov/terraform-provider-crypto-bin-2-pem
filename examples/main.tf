terraform {
  required_version = ">= 1.10.0"

  required_providers {
    crypto-bin-2-pem = {
      source  = "dburianov/crypto-bin-2-pem"
      version = ">= 0.1.0"
    }
    vault = {
      source = "hashicorp/vault"
    }
  }
}

provider "crypto-bin-2-pem" {}
provider "vault" {}

# Existing Vault provider data sources supply Base64-encoded DER/raw material.
ephemeral "crypto-bin-2-pem_key_convert" "transit" {
  for_each = var.transit_keys

  key_type = each.value.key_type

  private_key_base64 = try(
    jsondecode(data.vault_generic_secret.transit_private[each.key].data["keys"])[each.value.version],
    null
  )
  public_key_base64 = try(
    jsondecode(data.vault_generic_secret.transit_public[each.key].data["keys"])[each.value.version],
    null
  )

  output_format = "pem"
}

resource "vault_kv_secret_v2" "transit_key" {
  for_each = var.transit_keys

  mount = vault_mount.example.path
  name  = "signing-keys/${each.key}/${each.value.version}"

  data_json_wo = jsonencode({
    key_type    = each.value.key_type
    version     = each.value.version
    private_key = ephemeral.crypto-bin-2-pem_key_convert.transit[each.key].private_key
    public_key  = ephemeral.crypto-bin-2-pem_key_convert.transit[each.key].public_key
  })

  data_json_wo_version = each.value.version
}
