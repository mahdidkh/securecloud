output "app_url" {
  value = "${local.site_scheme}://${local.site_host}"
}
output "dashboard_url" {
  value = "${local.site_scheme}://${local.site_host}/dashboard/"
}
output "instance_id" { value = aws_instance.taiga.id }
output "rds_endpoint" { value = aws_db_instance.this.address }
output "admin_username" { value = "admin" }
output "admin_password" {
  value     = random_password.admin.result
  sensitive = true
}
output "ecr_repositories" { value = { for k, r in aws_ecr_repository.p2 : k => r.repository_url } }
output "ml_internal_url" { value = "http://${aws_lb.ml.dns_name}" }
