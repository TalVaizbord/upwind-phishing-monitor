output "alb_url" {
  description = "Public URL of the Email Phishing Detector Web UI"
  value       = "http://${aws_lb.main.dns_name}"
}

output "health_check_url" {
  description = "Health check endpoint behind the ALB"
  value       = "http://${aws_lb.main.dns_name}/health"
}

output "ec2_instance_ids" {
  description = "IDs of the two application EC2 instances"
  value       = aws_instance.app[*].id
}

output "cloudwatch_log_group" {
  description = "Centralized CloudWatch Log Group name"
  value       = aws_cloudwatch_log_group.app.name
}

output "cloudwatch_dashboard_url" {
  description = "Direct link to the AWS CloudWatch Dashboard"
  value       = "https://${var.aws_region}.console.aws.amazon.com/cloudwatch/home?region=${var.aws_region}#dashboards:name=${aws_cloudwatch_dashboard.main.dashboard_name}"
}