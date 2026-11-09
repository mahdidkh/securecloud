# =====================================================================
#  Phase 2 : service ML (prive) + dashboard, sur ECS Fargate
#   - ML service : sous-reseaux ML, derriere un ALB INTERNE
#   - Dashboard backend + frontend : sous-reseaux app, derriere l'ALB public
#  (Les services Fargate ne se parlent pas par nom : pas besoin de Cloud Map.)
# =====================================================================

locals {
  account_id        = data.aws_caller_identity.current.account_id
  model_bucket      = "secureapp-ml-models-${local.account_id}"
  events_bucket     = "secureapp-security-events-${local.account_id}"
  p2_services       = ["ml-service", "dashboard-backend", "dashboard-frontend"]
  main_listener_arn = local.https_enabled ? aws_lb_listener.https[0].arn : aws_lb_listener.http.arn
  p2_image          = { for k, r in aws_ecr_repository.p2 : k => "${r.repository_url}:${var.phase2_image_tag}" }
}

data "aws_iam_role" "lab" {
  name = "LabRole"
}

resource "aws_ecr_repository" "p2" {
  for_each             = toset(local.p2_services)
  name                 = "${var.project}/${each.key}"
  image_tag_mutability = "MUTABLE"
  force_delete         = true
  image_scanning_configuration { scan_on_push = true }
}

resource "aws_ecs_cluster" "p2" {
  name = "${var.project}-cluster"
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_cloudwatch_log_group" "p2" {
  for_each          = toset(local.p2_services)
  name              = "/ecs/${var.project}/${each.key}"
  retention_in_days = 30
}

# ---------- Groupes de securite ----------
resource "aws_security_group" "dash" {
  name_prefix = "${var.project}-dash-"
  vpc_id      = aws_vpc.this.id
  lifecycle { create_before_destroy = true }
}
resource "aws_security_group" "ml_alb" {
  name_prefix = "${var.project}-mlalb-"
  vpc_id      = aws_vpc.this.id
  lifecycle { create_before_destroy = true }
}
resource "aws_security_group" "ml" {
  name_prefix = "${var.project}-ml-"
  vpc_id      = aws_vpc.this.id
  lifecycle { create_before_destroy = true }
}

# ALB public -> dashboard (frontend 80, backend 8080)
resource "aws_vpc_security_group_ingress_rule" "dash_front_from_alb" {
  security_group_id            = aws_security_group.dash.id
  referenced_security_group_id = aws_security_group.alb.id
  from_port                    = 80
  to_port                      = 80
  ip_protocol                  = "tcp"
}
resource "aws_vpc_security_group_ingress_rule" "dash_back_from_alb" {
  security_group_id            = aws_security_group.dash.id
  referenced_security_group_id = aws_security_group.alb.id
  from_port                    = 8080
  to_port                      = 8080
  ip_protocol                  = "tcp"
}
resource "aws_vpc_security_group_egress_rule" "dash_out" {
  security_group_id = aws_security_group.dash.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}
# Dashboard backend -> ALB interne ML ; l'hote Taiga peut aussi tester (curl)
resource "aws_vpc_security_group_ingress_rule" "mlalb_from_dash" {
  security_group_id            = aws_security_group.ml_alb.id
  referenced_security_group_id = aws_security_group.dash.id
  from_port                    = 80
  to_port                      = 80
  ip_protocol                  = "tcp"
}
resource "aws_vpc_security_group_ingress_rule" "mlalb_from_host" {
  security_group_id            = aws_security_group.ml_alb.id
  referenced_security_group_id = aws_security_group.app.id
  from_port                    = 80
  to_port                      = 80
  ip_protocol                  = "tcp"
}
resource "aws_vpc_security_group_egress_rule" "mlalb_out" {
  security_group_id = aws_security_group.ml_alb.id
  cidr_ipv4         = var.vpc_cidr
  ip_protocol       = "-1"
}
# ALB interne -> ML service (8000)
resource "aws_vpc_security_group_ingress_rule" "ml_from_mlalb" {
  security_group_id            = aws_security_group.ml.id
  referenced_security_group_id = aws_security_group.ml_alb.id
  from_port                    = 8000
  to_port                      = 8000
  ip_protocol                  = "tcp"
}
resource "aws_vpc_security_group_egress_rule" "ml_out" {
  security_group_id = aws_security_group.ml.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

# ---------- ALB interne pour le service ML ----------
resource "aws_lb" "ml" {
  name               = "${var.project}-ml-internal"
  internal           = true
  load_balancer_type = "application"
  subnets            = aws_subnet.ml[*].id
  security_groups    = [aws_security_group.ml_alb.id]
}

resource "aws_lb_target_group" "ml" {
  name        = "${var.project}-ml"
  port        = 8000
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = aws_vpc.this.id
  health_check {
    path    = "/health"
    matcher = "200"
  }
}

resource "aws_lb_listener" "ml" {
  load_balancer_arn = aws_lb.ml.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.ml.arn
  }
}

# ---------- Routage de l'ALB public vers le dashboard ----------
resource "aws_lb_target_group" "dash_front" {
  name        = "${var.project}-dash-front"
  port        = 80
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = aws_vpc.this.id
  health_check {
    path    = "/healthz"
    matcher = "200"
  }
}

resource "aws_lb_target_group" "dash_back" {
  name        = "${var.project}-dash-back"
  port        = 8080
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = aws_vpc.this.id
  health_check {
    path    = "/dashboard-api/health"
    matcher = "200"
  }
}

resource "aws_lb_listener_rule" "dash_front" {
  listener_arn = local.main_listener_arn
  priority     = 10
  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.dash_front.arn
  }
  condition {
    path_pattern { values = ["/dashboard", "/dashboard/*"] }
  }
}

resource "aws_lb_listener_rule" "dash_back" {
  listener_arn = local.main_listener_arn
  priority     = 20
  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.dash_back.arn
  }
  condition {
    path_pattern { values = ["/dashboard-api/*"] }
  }
}

# ---------- Task definitions (Fargate) ----------
locals {
  p2_log = { for k in local.p2_services : k => {
    logDriver = "awslogs"
    options = {
      awslogs-group         = aws_cloudwatch_log_group.p2[k].name
      awslogs-region        = var.region
      awslogs-stream-prefix = "ecs"
    }
  } }
}

resource "aws_ecs_task_definition" "ml_service" {
  family                   = "${var.project}-ml-service"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = data.aws_iam_role.lab.arn
  task_role_arn            = data.aws_iam_role.lab.arn
  container_definitions = jsonencode([{
    name         = "ml-service"
    image        = local.p2_image["ml-service"]
    essential    = true
    portMappings = [{ containerPort = 8000, protocol = "tcp" }]
    environment = [
      { name = "MODEL_BUCKET", value = local.model_bucket },
      { name = "MODEL_KEY", value = "model/model.joblib" },
      { name = "AWS_REGION", value = var.region },
    ]
    logConfiguration = local.p2_log["ml-service"]
  }])
}

resource "aws_ecs_task_definition" "dash_backend" {
  family                   = "${var.project}-dashboard-backend"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = data.aws_iam_role.lab.arn
  task_role_arn            = data.aws_iam_role.lab.arn
  container_definitions = jsonencode([{
    name         = "dashboard-backend"
    image        = local.p2_image["dashboard-backend"]
    essential    = true
    portMappings = [{ containerPort = 8080, protocol = "tcp" }]
    environment = [
      { name = "EVENTS_BUCKET", value = local.events_bucket },
      { name = "ML_URL", value = "http://${aws_lb.ml.dns_name}" },
      { name = "AWS_REGION", value = var.region },
    ]
    logConfiguration = local.p2_log["dashboard-backend"]
  }])
}

resource "aws_ecs_task_definition" "dash_frontend" {
  family                   = "${var.project}-dashboard-frontend"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = data.aws_iam_role.lab.arn
  task_role_arn            = data.aws_iam_role.lab.arn
  container_definitions = jsonencode([{
    name             = "dashboard-frontend"
    image            = local.p2_image["dashboard-frontend"]
    essential        = true
    portMappings     = [{ containerPort = 80, protocol = "tcp" }]
    logConfiguration = local.p2_log["dashboard-frontend"]
  }])
}

# ---------- Services ECS Fargate ----------
resource "aws_ecs_service" "ml_service" {
  name                              = "ml-service"
  cluster                           = aws_ecs_cluster.p2.id
  task_definition                   = aws_ecs_task_definition.ml_service.arn
  desired_count                     = 1
  launch_type                       = "FARGATE"
  health_check_grace_period_seconds = 120
  network_configuration {
    subnets          = aws_subnet.ml[*].id
    security_groups  = [aws_security_group.ml.id]
    assign_public_ip = false
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.ml.arn
    container_name   = "ml-service"
    container_port   = 8000
  }
  depends_on = [aws_lb_listener.ml]
}

resource "aws_ecs_service" "dash_backend" {
  name                              = "dashboard-backend"
  cluster                           = aws_ecs_cluster.p2.id
  task_definition                   = aws_ecs_task_definition.dash_backend.arn
  desired_count                     = 1
  launch_type                       = "FARGATE"
  health_check_grace_period_seconds = 60
  network_configuration {
    subnets          = aws_subnet.app[*].id
    security_groups  = [aws_security_group.dash.id]
    assign_public_ip = false
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.dash_back.arn
    container_name   = "dashboard-backend"
    container_port   = 8080
  }
  depends_on = [aws_lb_listener_rule.dash_back]
}

resource "aws_ecs_service" "dash_frontend" {
  name                              = "dashboard-frontend"
  cluster                           = aws_ecs_cluster.p2.id
  task_definition                   = aws_ecs_task_definition.dash_frontend.arn
  desired_count                     = 1
  launch_type                       = "FARGATE"
  health_check_grace_period_seconds = 60
  network_configuration {
    subnets          = aws_subnet.app[*].id
    security_groups  = [aws_security_group.dash.id]
    assign_public_ip = false
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.dash_front.arn
    container_name   = "dashboard-frontend"
    container_port   = 80
  }
  depends_on = [aws_lb_listener_rule.dash_front]
}
