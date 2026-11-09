variable "region" {
  type    = string
  default = "us-east-1"
}
variable "project" {
  type    = string
  default = "secureapp"
}
variable "vpc_cidr" {
  type    = string
  default = "10.0.0.0/16"
}
variable "single_nat_gateway" {
  type    = bool
  default = true
}

# --- Options AWS Academy ---
variable "enable_https" {
  type    = bool
  default = false
}
variable "domain_name" {
  type    = string
  default = ""
}
variable "route53_zone_id" {
  type    = string
  default = ""
}
variable "enable_waf" {
  type    = bool
  default = false
}

# --- Taiga sur EC2 (docker compose) ---
variable "instance_type" {
  description = "t3.large (8 Go). Si refusé par le lab : t3.medium"
  type        = string
  default     = "t3.large"
}
variable "public_register" {
  type    = string
  default = "false"
}

# --- Base de données ---
variable "db_name" {
  type    = string
  default = "taiga"
}
variable "db_username" {
  type    = string
  default = "taigaadmin"
}
variable "db_instance_class" {
  type    = string
  default = "db.t3.medium"
}
variable "db_multi_az" {
  type    = bool
  default = true
}
variable "deletion_protection" {
  type    = bool
  default = false
}

variable "acm_certificate_arn" {
  description = "ARN d'un certificat ACM (importe ou emis). Active l'ecouteur HTTPS de l'ALB."
  type        = string
  default     = ""
}
variable "phase2_image_tag" {
  type    = string
  default = "latest"
}
