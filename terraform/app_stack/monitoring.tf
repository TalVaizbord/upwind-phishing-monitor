# --- Centralized Log Group (7-day retention to control costs) ---

resource "aws_cloudwatch_log_group" "app" {
  name              = local.log_group_name
  retention_in_days = 7

  tags = {
    Name = "${var.project_name}-logs"
  }
}

# --- Metric Filters on Structured JSON Logs ---

resource "aws_cloudwatch_log_metric_filter" "phishing_detected" {
  name           = "${var.project_name}-phishing-detected"
  log_group_name = aws_cloudwatch_log_group.app.name
  pattern        = "{ $.event = \"email_scanned\" && $.is_phishing IS TRUE }"

  metric_transformation {
    name          = "PhishingDetectedCount"
    namespace     = "UpwindPhishing/Application"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_log_metric_filter" "app_errors" {
  name           = "${var.project_name}-app-errors"
  log_group_name = aws_cloudwatch_log_group.app.name
  pattern        = "{ $.level = \"ERROR\" }"

  metric_transformation {
    name          = "AppErrorCount"
    namespace     = "UpwindPhishing/Application"
    value         = "1"
    default_value = "0"
  }
}

# --- CloudWatch Alarms ---

resource "aws_cloudwatch_metric_alarm" "unhealthy_hosts" {
  alarm_name          = "${var.project_name}-unhealthy-hosts"
  alarm_description   = "Critical: At least one EC2 target failed /health check behind ALB"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 2
  metric_name         = "UnHealthyHostCount"
  namespace           = "AWS/ApplicationELB"
  period              = 60
  statistic           = "Maximum"
  threshold           = 1
  treat_missing_data  = "notBreaching"

  dimensions = {
    LoadBalancer = aws_lb.main.arn_suffix
    TargetGroup  = aws_lb_target_group.app.arn_suffix
  }
}

resource "aws_cloudwatch_metric_alarm" "alb_5xx" {
  alarm_name          = "${var.project_name}-target-5xx-spike"
  alarm_description   = "Application returned 3 or more 5XX errors within 1 minute"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "HTTPCode_Target_5XX_Count"
  namespace           = "AWS/ApplicationELB"
  period              = 60
  statistic           = "Sum"
  threshold           = 3
  treat_missing_data  = "notBreaching"

  dimensions = {
    LoadBalancer = aws_lb.main.arn_suffix
  }
}

resource "aws_cloudwatch_metric_alarm" "ec2_high_cpu" {
  count               = 2
  alarm_name          = "${var.project_name}-ec2-${count.index + 1}-high-cpu"
  alarm_description   = "EC2 instance ${count.index + 1} CPU exceeded 80% for 10 minutes"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "CPUUtilization"
  namespace           = "AWS/EC2"
  period              = 300
  statistic           = "Average"
  threshold           = 80
  treat_missing_data  = "notBreaching"

  dimensions = {
    InstanceId = aws_instance.app[count.index].id
  }
}

resource "aws_cloudwatch_metric_alarm" "rds_high_cpu" {
  alarm_name          = "${var.project_name}-rds-high-cpu"
  alarm_description   = "RDS PostgreSQL CPU exceeded 80% for 10 minutes"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "CPUUtilization"
  namespace           = "AWS/RDS"
  period              = 300
  statistic           = "Average"
  threshold           = 80
  treat_missing_data  = "notBreaching"

  dimensions = {
    DBInstanceIdentifier = local.rds_identifier
  }
}

# --- Unified CloudWatch Operations Dashboard ---

resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = "${var.project_name}-dashboard"

  dashboard_body = jsonencode({
    widgets = [
      {
        type   = "metric"
        x      = 0
        y      = 0
        width  = 12
        height = 6
        properties = {
          title  = "ALB Requests & Target Latency (sec)"
          region = var.aws_region
          stat   = "Sum"
          period = 60
          metrics = [
            ["AWS/ApplicationELB", "RequestCount", "LoadBalancer", aws_lb.main.arn_suffix, { label = "Request Count", stat = "Sum" }],
            ["AWS/ApplicationELB", "TargetResponseTime", "LoadBalancer", aws_lb.main.arn_suffix, { label = "Avg Latency (s)", stat = "Average", yAxis = "right" }]
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 0
        width  = 12
        height = 6
        properties = {
          title  = "ALB Target Health & HTTP Errors"
          region = var.aws_region
          period = 60
          metrics = [
            ["AWS/ApplicationELB", "HealthyHostCount", "TargetGroup", aws_lb_target_group.app.arn_suffix, "LoadBalancer", aws_lb.main.arn_suffix, { label = "Healthy Hosts", stat = "Minimum" }],
            ["AWS/ApplicationELB", "UnHealthyHostCount", "TargetGroup", aws_lb_target_group.app.arn_suffix, "LoadBalancer", aws_lb.main.arn_suffix, { label = "Unhealthy Hosts", stat = "Maximum" }],
            ["AWS/ApplicationELB", "HTTPCode_Target_4XX_Count", "LoadBalancer", aws_lb.main.arn_suffix, { label = "Target 4XX", stat = "Sum" }],
            ["AWS/ApplicationELB", "HTTPCode_Target_5XX_Count", "LoadBalancer", aws_lb.main.arn_suffix, { label = "Target 5XX", stat = "Sum" }]
          ]
        }
      },
      {
        type   = "metric"
        x      = 0
        y      = 6
        width  = 12
        height = 6
        properties = {
          title  = "EC2 CPU Utilization (%)"
          region = var.aws_region
          stat   = "Average"
          period = 60
          metrics = [
            ["AWS/EC2", "CPUUtilization", "InstanceId", aws_instance.app[0].id, { label = "EC2 #1 CPU" }],
            ["AWS/EC2", "CPUUtilization", "InstanceId", aws_instance.app[1].id, { label = "EC2 #2 CPU" }]
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 6
        width  = 12
        height = 6
        properties = {
          title  = "EC2 Memory & Disk Usage (CloudWatch Agent)"
          region = var.aws_region
          stat   = "Average"
          period = 60
          metrics = [
            ["CWAgent", "mem_used_percent", "InstanceId", aws_instance.app[0].id, { label = "EC2 #1 Memory %" }],
            ["CWAgent", "mem_used_percent", "InstanceId", aws_instance.app[1].id, { label = "EC2 #2 Memory %" }],
            ["CWAgent", "disk_used_percent", "InstanceId", aws_instance.app[0].id, { label = "EC2 #1 Disk %" }],
            ["CWAgent", "disk_used_percent", "InstanceId", aws_instance.app[1].id, { label = "EC2 #2 Disk %" }]
          ]
        }
      },
      {
        type   = "metric"
        x      = 0
        y      = 12
        width  = 12
        height = 6
        properties = {
          title  = "RDS PostgreSQL CPU & Connections"
          region = var.aws_region
          stat   = "Average"
          period = 60
          metrics = [
            ["AWS/RDS", "CPUUtilization", "DBInstanceIdentifier", local.rds_identifier, { label = "RDS CPU %" }],
            ["AWS/RDS", "DatabaseConnections", "DBInstanceIdentifier", local.rds_identifier, { label = "Active Connections", yAxis = "right" }]
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 12
        width  = 12
        height = 6
        properties = {
          title  = "Security & App Events (Log Metric Filters)"
          region = var.aws_region
          stat   = "Sum"
          period = 60
          metrics = [
            ["UpwindPhishing/Application", "PhishingDetectedCount", { label = "Phishing Emails Detected" }],
            ["UpwindPhishing/Application", "AppErrorCount", { label = "App ERROR Logs" }]
          ]
        }
      },
      {
        type   = "metric"
        x      = 0
        y      = 18
        width  = 12
        height = 6
        properties = {
          title  = "ElastiCache Redis Hits & Misses"
          region = var.aws_region
          stat   = "Sum"
          period = 60
          metrics = [
            ["AWS/ElastiCache", "CacheHits", "CacheClusterId", local.redis_cluster_id, "CacheNodeId", "0001", { label = "Cache Hits" }],
            ["AWS/ElastiCache", "CacheMisses", "CacheClusterId", local.redis_cluster_id, "CacheNodeId", "0001", { label = "Cache Misses" }]
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 18
        width  = 12
        height = 6
        properties = {
          title  = "ElastiCache Redis CPU & Memory (%)"
          region = var.aws_region
          stat   = "Average"
          period = 60
          metrics = [
            ["AWS/ElastiCache", "CPUUtilization", "CacheClusterId", local.redis_cluster_id, "CacheNodeId", "0001", { label = "Redis CPU %" }],
            ["AWS/ElastiCache", "DatabaseMemoryUsagePercentage", "CacheClusterId", local.redis_cluster_id, "CacheNodeId", "0001", { label = "Redis Memory %" }]
          ]
        }
      }
    ]
  })
}