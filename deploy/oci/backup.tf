# Backups do banco no Object Storage (ADR 0014). Always Free: 20 GB.
data "oci_objectstorage_namespace" "ns" {
  compartment_id = var.tenancy_ocid
}

resource "oci_objectstorage_bucket" "backups" {
  compartment_id = local.compartimento
  namespace      = data.oci_objectstorage_namespace.ns.namespace
  name           = "panpanzero-backups"
  access_type    = "NoPublicAccess"
  storage_tier   = "Standard"
  # Com versões, um envio com o mesmo nome não apaga a cópia anterior.
  versioning    = "Enabled"
  freeform_tags = local.tags
}

# O serviço de Object Storage precisa de permissão para aplicar o ciclo de vida.
resource "oci_identity_policy" "ciclo_de_vida" {
  compartment_id = var.tenancy_ocid
  name           = "panpanzero-ciclo-de-vida-backups"
  description    = "Permite ao Object Storage apagar backups antigos do Pan-Pan Zero."
  statements = [
    "Allow service objectstorage-${var.regiao} to manage object-family in tenancy",
  ]
  freeform_tags = local.tags
}

resource "oci_objectstorage_object_lifecycle_policy" "retencao" {
  namespace = data.oci_objectstorage_namespace.ns.namespace
  bucket    = oci_objectstorage_bucket.backups.name

  rules {
    name        = "diarios-7-dias"
    action      = "DELETE"
    is_enabled  = true
    time_amount = 8
    time_unit   = "DAYS"
    object_name_filter {
      inclusion_prefixes = ["diario/"]
    }
  }

  rules {
    name        = "semanais-4-semanas"
    action      = "DELETE"
    is_enabled  = true
    time_amount = 29
    time_unit   = "DAYS"
    object_name_filter {
      inclusion_prefixes = ["semanal/"]
    }
  }

  rules {
    name        = "versoes-antigas"
    action      = "DELETE"
    target      = "previous-object-versions"
    is_enabled  = true
    time_amount = 30
    time_unit   = "DAYS"
  }

  depends_on = [oci_identity_policy.ciclo_de_vida]
}

# Link de envio que só grava: não lê, não lista e não apaga. Fica no deploy/.env do
# servidor; os backups já saem cifrados, então o link vazado não expõe dados.
resource "oci_objectstorage_preauthrequest" "envio" {
  namespace    = data.oci_objectstorage_namespace.ns.namespace
  bucket       = oci_objectstorage_bucket.backups.name
  name         = "panpanzero-envio-backups"
  access_type  = "AnyObjectWrite"
  time_expires = var.backup_link_expira_em
}
