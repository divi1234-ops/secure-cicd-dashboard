provider "aws" {
  region = "ap-south-1"
}

# PLANTED ISSUE: public, unencrypted bucket
resource "aws_s3_bucket" "data" {
  bucket = "demo-data-bucket-12345"
  acl    = "public-read"
}
