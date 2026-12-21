output "ip_publico" {
  description = "IP para os registros A no DNS e para o SSH."
  value       = oci_core_instance.servidor.public_ip
}

output "ssh" {
  description = "Comando para entrar no servidor."
  value       = "ssh ubuntu@${oci_core_instance.servidor.public_ip}"
}

output "imagem" {
  description = "Imagem do Ubuntu usada na criação."
  value       = data.oci_core_images.ubuntu.images[0].display_name
}

output "link_backup" {
  description = "Link de envio dos backups para o deploy/.env (PANPAN_BACKUP_LINK). Veja com: tofu output -raw link_backup"
  value       = "https://objectstorage.${var.regiao}.oraclecloud.com${oci_objectstorage_preauthrequest.envio.access_uri}"
  sensitive   = true
}
