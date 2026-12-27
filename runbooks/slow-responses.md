# Slow responses
Symptoms: high p95 latency without errors.
Cause: usually a slow query or a traffic spike.
Fix: check traffic first. Add capacity. Do not roll back unless a deploy just happened.
