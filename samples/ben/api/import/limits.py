"""Rate limiter for the import API: fixed window per client, kept in Postgres."""

WINDOW_SECONDS = 60
MAX_REQUESTS = 60


def allowed(client_id: str, now: int, counts: dict[tuple[str, int], int]) -> bool:
    """True if this client may make one more request in the current window."""
    window = now // WINDOW_SECONDS
    used = counts.get((client_id, window), 0)
    if used >= MAX_REQUESTS:
        return False
    counts[(client_id, window)] = used + 1
    return True
