# Infraestrutura da Oracle Cloud (Always Free) para o Pan-Pan Zero (ADR 0013).
# Uso: docs/operacao/publicacao-oracle.md

terraform {
  required_version = ">= 1.10"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = "~> 10.0"
    }
  }
}

# Autenticação por chave de API, lida do ~/.oci/config (perfil DEFAULT ou
# OCI_CONFIG_FILE_PROFILE). Nenhuma credencial fica no repositório.
provider "oci" {
  region = var.regiao
}
