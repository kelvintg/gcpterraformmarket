terraform {
  backend "gcs" {
    bucket = "__STATE_BUCKET__"
    prefix = "tenants/__TENANT__"
  }
}
