"""SecurityOperationCenterFirst core library.

Shared by the pipeline worker pools, the Cloud Functions and the portal API:
  events      normalized event model and Pub/Sub encoding
  normalize   parsers for every supported log source (flows 1-3)
  rules       streaming detection rules engine (rules as code, YAML)
  alerts      alert store (Firestore) and alert history (Pub/Sub -> BigQuery)
  gemini      Gemini on Vertex AI (Google models only)
  anomaly     feature definitions shared by the trainer and the scorer
"""

__version__ = "2026.11.6"
