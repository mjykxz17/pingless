"""Load Acme's account export into staging."""


def dedupe(rows: list[dict]) -> tuple[list[dict], list[dict]]:
    """Keep the most recently updated row per email; return (kept, rejected)."""
    newest: dict[str, dict] = {}
    rejected = []
    for row in sorted(rows, key=lambda r: r['updated_at']):
        email = row['email'].lower()
        if email in newest:
            rejected.append(newest[email])
        newest[email] = row
    return list(newest.values()), rejected
