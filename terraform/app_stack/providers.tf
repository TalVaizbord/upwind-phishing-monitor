terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project   = var.project_name
      ManagedBy = "terraform"
      Layer     = "app_stack"
    }
  }
}

# Pull VPC, Subnets, and RDS outputs automatically from foundation
data "terraform_remote_state" "foundation" {
  backend = "local"

  config = {
    path = "../foundation/terraform.tfstate"
  }
}

locals {
  vpc_id            = data.terraform_remote_state.foundation.outputs.vpc_id
  public_subnet_ids = data.terraform_remote_state.foundation.outputs.public_subnet_ids
  rds_sg_id         = data.terraform_remote_state.foundation.outputs.rds_security_group_id
  rds_address       = data.terraform_remote_state.foundation.outputs.rds_address
  rds_port          = data.terraform_remote_state.foundation.outputs.rds_port
  rds_identifier    = split(".", data.terraform_remote_state.foundation.outputs.rds_address)[0]
  db_name           = data.terraform_remote_state.foundation.outputs.db_name
  db_username       = data.terraform_remote_state.foundation.outputs.db_username
  db_password       = data.terraform_remote_state.foundation.outputs.db_password
  redis_endpoint    = data.terraform_remote_state.foundation.outputs.redis_endpoint
  redis_port        = data.terraform_remote_state.foundation.outputs.redis_port
  redis_cluster_id  = data.terraform_remote_state.foundation.outputs.redis_cluster_id
  redis_sg_id       = data.terraform_remote_state.foundation.outputs.redis_security_group_id
  log_group_name    = "/${var.project_name}/app"
}