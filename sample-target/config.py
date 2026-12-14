"""App configuration.

NOTE (intentional vulnerability): secrets are hardcoded and committed to source control.
Real apps must load these from a secret manager / environment, never from a checked-in file.
"""

SECRET_KEY = "super-secret-flask-key-12345"          # hardcoded app secret
DB_PASSWORD = "admin:admin"                           # hardcoded DB credentials
ADMIN_TOKEN = "let-me-in-please"                      # hardcoded admin bypass token
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"               # committed cloud credential
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
