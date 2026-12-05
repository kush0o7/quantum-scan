resource "aws_kms_key" "k" {
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
}
variable "key_type" {
  key_type = "RSA"
}
