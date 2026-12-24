variable "policy" {
  default = "ELBSecurityPolicy-2016-08"
}

resource "aws_kms_key" "data" {
  description = "Encrypts with RSA, says this text"
}

resource "aws_kms_key" "signing" {
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P384"
}

resource "tls_private_key" "ca" {
  algorithm = "RSA"
  rsa_bits  = 3072
}

resource "aws_lb_listener" "web" {
  port            = 443
  protocol        = "HTTPS"
  ssl_policy      = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn = aws_acm_certificate.web.arn

  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/1"
  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
    }
  }
}

resource "aws_lb_listener" "old" {
  port       = 8443
  protocol   = "TLS"
  ssl_policy = var.policy

  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/1"
  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
    }
  }
}

resource "aws_ebs_volume" "data" {
  size = 10

  availability_zone = "us-east-1a"
  encrypted         = true
}

resource "aws_acm_certificate" "web" {
  domain_name   = "web.example"
  key_algorithm = "EC_prime256v1"
}

resource "aws_instance" "web" {
  ami = "ami-1"

  instance_type = "t3.micro"
  user_data     = <<-EOT
    #!/bin/bash
    openssl req -x509 -newkey ed25519 -keyout /etc/k.pem -out /etc/c.pem -subj /CN=x
    echo "${md5("a")}" > /etc/version
  EOT
}

resource "aws_cloudfront_distribution" "web" {
  enabled = true

  origin {
    domain_name = "app.example"
    origin_id   = "app"
  }

  default_cache_behavior {
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
    target_origin_id       = "app"
    viewer_protocol_policy = "redirect-to-https"
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    acm_certificate_arn = aws_acm_certificate.web.arn
    ssl_support_method  = "sni-only"

    minimum_protocol_version = "TLSv1.1_2016"
  }
}
