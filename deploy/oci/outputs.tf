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
