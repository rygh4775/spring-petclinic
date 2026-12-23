Your focus area is **operational readiness**.

Look for changes that would make the application harder to run or recover: schema or data changes without a safe migration path across H2, MySQL and PostgreSQL, configuration that differs between profiles, missing error handling or timeouts on I/O, unbounded queries or N+1 access patterns, cache invalidation mistakes, logging that hides failures or leaks data, health and readiness behaviour, container and Kubernetes manifest changes that affect rollout, and build changes that affect reproducibility.
