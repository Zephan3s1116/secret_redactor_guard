from redactor.guard import redact_text

def main() -> None:
    sample = "Auth: Bearer abcdef1234567890XYZ | DB: postgres://app:s3cr3tPass@db.internal:5432/prod"
    report = redact_text(sample)
    print("Sanitized:", report.sanitized_text)
    print("Findings:", report.findings)
    print("Sanitized SHA-256:", report.sanitized_sha256)

if __name__ == "__main__":
    main()
