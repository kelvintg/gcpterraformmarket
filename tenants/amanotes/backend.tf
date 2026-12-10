terraform {
  backend "gcs" {
    bucket = "socf-tfstate-364a"
    prefix = "tenants/amanotes"
  }
}
