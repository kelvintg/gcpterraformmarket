# Operator inputs for the platform bootstrap. Seed values live in seed.auto.tfvars.
platform_admins = ["user:tienbnw@gmail.com"]

# Tenants in Asia pull images from the asia multi-region. Add "europe" / "us" when a customer
# in those geographies is onboarded.
registry_locations      = ["asia"]
release_bucket_location = "ASIA"

platform_budget_amount = 800 # HKD (billing account currency), about US$100
