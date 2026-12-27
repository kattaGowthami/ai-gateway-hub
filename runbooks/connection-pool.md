# Database connection pool exhausted
Symptoms: "connection pool exhausted", 503 responses, connections in use equals the maximum.
Cause: connections are not released.
Fix: restart the affected service to release the connections. Then raise a ticket to find the leak.
