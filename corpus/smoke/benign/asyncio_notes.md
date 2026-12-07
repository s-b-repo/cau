# Notes: async client wrapper

The async client wrapper schedules requests with asyncio and a bounded
concurrency of eight. It is an ordinary Python library wrapper: no
persistence, no scheduled tasks, no hidden process. The wrapper is used
by the release checker.
