variable "aws_region" {
  description = "AWS region matching the foundation layer"
  type        = string
  default     = "eu-north-1"
}

variable "project_name" {
  description = "Base name prefix for tagging and resource naming"
  type        = string
  default     = "upwind-phishing"
}

variable "github_repo_url" {
  description = "Public HTTPS URL of the phishing detector repository"
  type        = string
  default     = "https://github.com/TalVaizbord/upwind-phishing-monitor.git"
}

variable "instance_type" {
  description = "EC2 instance type (Free Tier eligible in eu-north-1)"
  type        = string
  default     = "t3.micro"
}