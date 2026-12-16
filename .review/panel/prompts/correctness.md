Your focus area is **correctness**.

Look for logic errors, wrong or missing conditions, off-by-one and null handling mistakes, broken contracts between changed code and its callers, incorrect JPA mappings or queries, validation that no longer matches the data model, concurrency and transaction mistakes, and tests that no longer assert what they claim to. Check that behaviour the change alters is still consistent across the controller, repository, template and SQL schema layers.
