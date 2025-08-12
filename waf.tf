# NEW: WAFv2 IP Set to store malicious IPs from AbuseIPDB
resource "aws_wafv2_ip_set" "abuseipdb_blacklist_ip_set" {
  name               = "AbuseIPDB-Malicious-IPs"
  description        = "IPs identified as malicious by AbuseIPDB"
  scope              = "REGIONAL" # Must match the scope of your Web ACL
  ip_address_version = "IPV4"
  addresses          = [] # This will be dynamically updated by the Lambda function

  tags = {
    Name = "AbuseIPDB-Malicious-IPs"
  }
}


# Define the AWS WAFv2 Web ACL
resource "aws_wafv2_web_acl" "my_web_acl" {
  name        = "my-web-app-acl"
  description = "WAF ACL for the web application"
  scope       = "REGIONAL" # Use REGIONAL for ALBs
    
  default_action {
    allow {} # Default to allowing traffic not explicitly blocked by rules
  }

  # Existing: AWS Managed Rules for Common Vulnerabilities
  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 1
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AWSManagedRulesCommon"
      sampled_requests_enabled   = true
    }
  }

  # Existing: AWS Managed Rules for IP Reputation List (known malicious IPs)
  rule {
    name     = "AWSManagedRulesAmazonIpReputationList"
    priority = 2
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesAmazonIpReputationList"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AWSManagedRulesIpReputation"
      sampled_requests_enabled   = true
    }
  }

  # Existing: Custom Rule: Rate-based rule to block excessive requests from a single IP
  rule {
    name     = "RateLimitIPs"
    priority = 3
    action {
      block {} # Block requests if the rate limit is exceeded
    }
    statement {
      rate_based_statement {
        limit              = 2000 # Max 2000 requests over a 5-minute period
        aggregate_key_type = "IP" # Aggregate by source IP address
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "RateLimitIPs"
      sampled_requests_enabled   = true
    }
  }

  # NEW: Rule to block IPs found in the AbuseIPDB IP Set
  rule {
    name     = "BlockAbuseIPDBMaliciousIPs"
    priority = 4 # Ensure this rule is evaluated before allowing traffic
    action {
      block {} # Block traffic from IPs in the set
    }
    statement {
      ip_set_reference_statement {
        arn = aws_wafv2_ip_set.abuseipdb_blacklist_ip_set.arn
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AbuseIPDBMaliciousIPs"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "WebAppACLMetrics"
    sampled_requests_enabled   = true
  }

  tags = {
    Name = "my-web-app-acl"
  }
}

resource "aws_wafv2_web_acl_association" "web_acl_association" {
  web_acl_arn = aws_wafv2_web_acl.my_web_acl.arn
  resource_arn = var.waf_resource_arn
}