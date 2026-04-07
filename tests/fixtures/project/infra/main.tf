resource "aws_security_group_rule" "x" {
  cidr_blocks = ["0.0.0.0/0"]
}
resource "aws_s3_bucket" "b" {
  acl = "public-read"
}
resource "aws_db_instance" "d" {
  password            = "notarealpassword"
  storage_encrypted   = false
  publicly_accessible = true
}
