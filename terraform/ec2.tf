data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-x86_64"]
  }
}

locals {
  site_scheme = local.https_enabled ? "https" : "http"
  ws_scheme   = local.https_enabled ? "wss" : "ws"
  site_host   = var.enable_https ? var.domain_name : aws_lb.this.dns_name
}

resource "aws_instance" "taiga" {
  ami                         = data.aws_ami.al2023.id
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.app[0].id
  vpc_security_group_ids      = [aws_security_group.app.id]
  iam_instance_profile        = "LabInstanceProfile" # profil fourni par AWS Academy
  user_data_replace_on_change = true

  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 2
  }

  root_block_device {
    volume_size = 30
    volume_type = "gp3"
    encrypted   = true
  }

  user_data = templatefile("${path.module}/user_data.sh.tftpl", {
    region          = var.region
    secret_arn      = aws_secretsmanager_secret.taiga.arn
    site_scheme     = local.site_scheme
    ws_scheme       = local.ws_scheme
    site_host       = local.site_host
    db_host         = aws_db_instance.this.address
    public_register = var.public_register
  })

  # NAT + RDS + secret doivent exister avant le démarrage du script
  depends_on = [
    aws_nat_gateway.this,
    aws_route_table_association.app,
    aws_db_instance.this,
    aws_secretsmanager_secret_version.taiga,
  ]

  tags = { Name = "${var.project}-taiga" }
}

resource "aws_lb_target_group_attachment" "taiga" {
  target_group_arn = aws_lb_target_group.gateway.arn
  target_id        = aws_instance.taiga.id
  port             = 9000
}
