variable "regiao" {
  description = "Região inicial (home region) da conta, por exemplo sa-saopaulo-1. O Always Free só vale nela."
  type        = string
}

variable "tenancy_ocid" {
  description = "OCID da tenancy (Perfil → Tenancy). Também serve como compartimento, se nenhum outro for informado."
  type        = string
}

variable "compartimento_ocid" {
  description = "OCID do compartimento onde criar os recursos. Vazio = raiz da tenancy."
  type        = string
  default     = ""
}

variable "chave_ssh_publica" {
  description = "Conteúdo da sua chave SSH pública (ssh-ed25519 ...). A privada nunca sai do seu computador."
  type        = string
}

variable "ip_administrador" {
  description = "Seu IP público em CIDR (por exemplo 203.0.113.7/32). Só ele acessa a porta 22."
  type        = string
  validation {
    condition     = can(cidrhost(var.ip_administrador, 0)) && var.ip_administrador != "0.0.0.0/0"
    error_message = "Informe um CIDR válido e restrito, como 203.0.113.7/32; não abra o SSH para a internet inteira."
  }
}

variable "ocpus" {
  description = "OCPUs da VM Ampere A1. O Always Free cobre 2 no total."
  type        = number
  default     = 2
}

variable "memoria_gb" {
  description = "Memória da VM em GB. O Always Free cobre 12 no total."
  type        = number
  default     = 12
}

variable "disco_gb" {
  description = "Disco de boot em GB. O Always Free cobre 200 GB somando todos os volumes."
  type        = number
  default     = 100
}

variable "ubuntu_versao" {
  description = "Versão do Ubuntu da imagem da Oracle para ARM."
  type        = string
  default     = "24.04"
}

variable "backup_link_expira_em" {
  description = "Validade do link de envio dos backups (RFC 3339). Renove antes de vencer."
  type        = string
  default     = "2027-12-31T23:59:59Z"
}
