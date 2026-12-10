# Written by bootstrap/seed.sh.
terraform {
  backend "gcs" {
    bucket = "socf-tfstate-364a"
    prefix = "bootstrap"
  }
}
