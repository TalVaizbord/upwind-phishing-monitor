data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-x86_64"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

resource "aws_instance" "app" {
  count                       = 2
  ami                         = data.aws_ami.al2023.id
  instance_type               = var.instance_type
  subnet_id                   = local.public_subnet_ids[count.index]
  vpc_security_group_ids      = [aws_security_group.ec2.id]
  iam_instance_profile        = aws_iam_instance_profile.ec2_profile.name
  user_data_replace_on_change = true

  # Enforce IMDSv2 to prevent SSRF metadata credential theft
  metadata_options {
    http_tokens = "required"
  }

  user_data = templatefile("${path.module}/user_data.sh.tftpl", {
    github_repo_url = var.github_repo_url
    db_username     = local.db_username
    db_password     = local.db_password
    rds_address     = local.rds_address
    rds_port        = local.rds_port
    db_name         = local.db_name
    redis_endpoint  = local.redis_endpoint
    redis_port      = local.redis_port
    log_group_name  = local.log_group_name
  })

  depends_on = [
    aws_cloudwatch_log_group.app,
    aws_security_group_rule.rds_from_ec2,
    aws_security_group_rule.redis_from_ec2
  ]

  tags = {
    Name = "${var.project_name}-ec2-${count.index + 1}"
  }
}