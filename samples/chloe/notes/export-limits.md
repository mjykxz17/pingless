# Rate limiting on the export API

12 Nov: tried a Redis token bucket for rate limiting the export API.
Dropped it. Staging has no Redis, so the limiter could not reach its store
and let every request through. It failed open and nobody noticed for a day.

If we rate limit again: use something that works without Redis, and make it
fail closed.
