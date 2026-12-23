# Email Phishing Detector (AWS + Terraform)

Web app and CLI tool that scans emails for phishing indicators, deployed on AWS using Terraform.
Runs on 2 EC2 instances behind an Application Load Balancer, backed by RDS PostgreSQL, ElastiCache Redis, and CloudWatch monitoring.

## Architecture Overview

Traffic flow:
`Internet (:80) -> ALB -> 2x EC2 FastAPI (:8000, across 2 AZs) -> RDS PostgreSQL (:5432) & ElastiCache Redis (:6379)`

The Terraform code is split into two folders connected with `terraform_remote_state`:
* `terraform/foundation/` — VPC, 2 public + 2 private subnets across 2 AZs, Internet Gateway, route tables, RDS PostgreSQL, and ElastiCache Redis.
* `terraform/app_stack/` — IAM Role, security group rules, ALB, 2 EC2 instances (Amazon Linux 2023 + `user_data`), CloudWatch logs, metric filters, alarms, and dashboard.

I separated the two stacks so that replacing or updating the EC2 instances doesn't touch the database or Redis.

## What's Inside

* **Phishing Scanner (`app/detector.py`, `app/main.py`, `app/cli.py`):**
  * Checks emails for suspicious URLs/IPs, sender spoofing, urgent wording, and risky attachments, then calculates a risk score (`Low` / `Medium` / `High`).
  * Works via Web UI (file upload up to 2MB or pasted text) or CLI.
  * Shows the scan history from PostgreSQL together with the EC2 hostname (`Served By`) to verify load balancing between both instances.
* **Redis Caching (`app/cache.py` — ElastiCache):**
  * Hashes email content (`SHA-256`) and caches scan results in Redis so duplicate emails don't need to be re-analyzed, while still logging every scan in PostgreSQL and CloudWatch (`cache_hit: true/false`).
  * Caches `/api/history` for 60 seconds and clears it using `scan_iter` whenever a new scan is saved.
  * If Redis isn't configured locally or becomes unreachable, the app falls back to normal analysis and RDS without crashing.
* **Security:**
  * RDS and ElastiCache sit in private subnets with no public access.
  * Security groups only allow traffic from the previous layer (`ALB :80` -> `EC2 :8000` -> `RDS :5432` and `Redis :6379`).
  * EC2 uses an IAM Role (no hardcoded AWS keys) with only `CloudWatchAgentServerPolicy` and `AmazonSSMManagedInstanceCore`.
  * No SSH port 22 open — instance access goes through AWS SSM Session Manager.
  * IMDSv2 is required on both EC2 instances, and `/etc/phishing-detector.env` is restricted with `chmod 600`.
* **Monitoring (CloudWatch):**
  * App writes single-line JSON logs (healthy `/health` pings are skipped to keep logs clean).
  * CloudWatch Agent runs on both EC2 instances to stream logs to `/upwind-phishing/app` (7-day retention) and send RAM/Disk metrics (`mem_used_percent`, `disk_used_percent`).
  * Two log metric filters track detected phishing emails and app `ERROR` logs.
  * Alarms cover unhealthy ALB targets, 5XX spikes, and sustained high CPU (>80% for 10 min) on EC2 and RDS, with `treat_missing_data = "notBreaching"`.
  * Single CloudWatch Dashboard (`upwind-phishing-dashboard`) covering ALB, EC2, RDS, app log events, and ElastiCache metrics.

## Issues I Ran Into & Fixed

1. **Metric filter wasn't counting phishing scans:** After scanning `phishing_email.txt`, the JSON log showed `"is_phishing": true`, but the dashboard stayed at `0`. In CloudWatch Metric Filters, `= true` checks for a string instead of a boolean — changing it to `IS TRUE` and applying the change fixed it on new scans.2. **IAM `403 AccessDenied` when adding ElastiCache:** My `terraform-deployer` IAM user only had permissions for the services I started with, so adding ElastiCache failed on `CreateCacheSubnetGroup`. After attaching ElastiCache permissions and re-running `terraform apply`, Terraform picked up from the existing state and created only the remaining resources.
2. **IAM `403 AccessDenied` when adding ElastiCache:** When I added Redis to Terraform, `apply` failed on `CreateCacheSubnetGroup` because my `terraform-deployer` IAM user didn't have ElastiCache permissions yet. Once I added the permissions and ran `terraform apply` again, everything went through smoothly.

## Run Locally

```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# CLI
python -m app.cli sample_emails/phishing_email.txt

# Web UI (uses local SQLite; Redis is skipped if REDIS_URL is not set)
uvicorn app.main:app --reload
```

App runs on `http://127.0.0.1:8000` (health check: `/health`).

## Deploy to AWS

Configure AWS CLI credentials and add a local `terraform.tfvars` file (ignored by Git) in each stack with your variables.

```bash
cd terraform/foundation
terraform init
terraform apply

cd ../app_stack
terraform init
terraform apply
```

Useful outputs after deploy:
```bash
terraform output alb_url
terraform output health_check_url
terraform output cloudwatch_dashboard_url
```

To tear down everything (reverse order):
```bash
cd terraform/app_stack && terraform destroy
cd ../foundation && terraform destroy
```

## Screenshots

### Web UI & Load Balancing (`Served By` across both EC2s)
![Web UI](docs/screenshots/web-ui-ha.png)

### CloudWatch Dashboard
![CloudWatch Top](docs/screenshots/cloudwatch-dashboard-top.png)
![CloudWatch Bottom](docs/screenshots/cloudwatch-dashboard-bottom.png)

## Next Steps for Production
* Move Terraform state from local files to an S3 backend with state locking.
* Add HTTPS (`443`) on the ALB using ACM and redirect HTTP to HTTPS.
* Replace fixed EC2 instances with an Auto Scaling Group for rolling updates and automatic recovery.
* Connect CloudWatch Alarms to an SNS topic (Slack / email) and move DB credentials to AWS Secrets Manager.