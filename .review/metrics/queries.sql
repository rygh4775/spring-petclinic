-- Metrics over the gated review pipeline. Run in the Athena workgroup petclinic-review.
-- Each query starts with a "-- name:" line. A run with no policy decision has a null tier.

-- name: decisions_by_tier
-- How often the policy gate allowed or blocked a change, per risk tier.
SELECT tier,
       count(*) AS runs,
       count_if(allowed) AS allowed,
       count_if(NOT allowed) AS blocked,
       round(100.0 * count_if(allowed) / count(*), 1) AS allowed_pct
FROM petclinic_review.runs
WHERE tier IS NOT NULL
GROUP BY tier
ORDER BY tier;

-- name: block_reasons
-- Why changes were blocked. Numbers are replaced with N so the same rule groups together.
SELECT regexp_replace(reason, '\d+', 'N') AS reason, count(*) AS runs, count(DISTINCT pr) AS pull_requests
FROM petclinic_review.runs
CROSS JOIN UNNEST(deny) AS t(reason)
GROUP BY 1
ORDER BY runs DESC;

-- name: review_agent_acceptance
-- Of the findings each review agent reported, how many verification kept. A low rate means a noisy review agent.
SELECT review_agent, model,
       count(*) AS runs,
       sum(reported) AS reported,
       sum(accepted) AS accepted,
       sum(needs_human) AS needs_human,
       sum(rejected) AS rejected,
       round(100.0 * sum(accepted) / nullif(sum(accepted) + sum(needs_human) + sum(rejected), 0), 1) AS accepted_pct
FROM petclinic_review.review_agents
GROUP BY review_agent, model
ORDER BY review_agent, model;

-- name: review_agent_cost
-- Tokens each review agent used, and tokens spent per finding that survived verification.
SELECT review_agent, model,
       count(*) AS runs,
       sum(input_tokens) AS input_tokens,
       sum(output_tokens) AS output_tokens,
       round(avg(input_tokens + output_tokens)) AS tokens_per_run,
       round(1.0 * sum(input_tokens + output_tokens) / nullif(sum(accepted), 0)) AS tokens_per_accepted_finding
FROM petclinic_review.review_agents
GROUP BY review_agent, model
ORDER BY review_agent, model;

-- name: verdicts
-- What verification made of the reported findings, by severity.
SELECT status, severity, count(*) AS findings, round(avg(confidence), 2) AS avg_confidence
FROM petclinic_review.findings
GROUP BY status, severity
ORDER BY status, severity;

-- name: findings_by_origin
-- Verified findings the change introduced, against ones that were already in the code.
SELECT origin, severity, count(*) AS findings
FROM petclinic_review.findings
WHERE status = 'verified'
GROUP BY origin, severity
ORDER BY origin, severity;

-- name: review_agent_agreement
-- How often a verified finding was reported by more than one review agent.
SELECT cardinality(also_reported_by) + 1 AS review_agents_reporting, count(*) AS findings
FROM petclinic_review.findings
WHERE status = 'verified'
GROUP BY 1
ORDER BY 1;

-- name: change_size_by_pr
-- Change size and outcome of each pull request's runs, oldest first.
SELECT pr,
       count(*) AS runs,
       min(recorded_at) AS first_run,
       max(tier) AS tier,
       max(changed_lines) AS max_changed_lines,
       max(files_changed) AS max_files,
       sum(important) AS important,
       count_if(allowed) AS allowed_runs
FROM petclinic_review.runs
WHERE pr IS NOT NULL AND tier IS NOT NULL
GROUP BY pr
ORDER BY first_run;

-- name: change_size_vs_findings
-- Whether larger changes draw more findings.
SELECT CASE WHEN changed_lines <= 50 THEN '1: up to 50'
            WHEN changed_lines <= 200 THEN '2: 51 to 200'
            WHEN changed_lines <= 400 THEN '3: 201 to 400'
            ELSE '4: over 400' END AS changed_lines,
       count(*) AS runs,
       round(avg(important), 1) AS avg_important,
       round(avg(minor), 1) AS avg_minor,
       round(100.0 * count_if(allowed) / count(*), 1) AS allowed_pct
FROM petclinic_review.runs
WHERE review_agents_ran
GROUP BY 1
ORDER BY 1;

-- name: agent_authored
-- Outcomes for changes written by a coding agent, against the rest.
SELECT agent_authored, provenance_complete,
       count(*) AS runs,
       count_if(allowed) AS allowed,
       round(avg(important), 1) AS avg_important
FROM petclinic_review.runs
WHERE tier IS NOT NULL
GROUP BY agent_authored, provenance_complete
ORDER BY 1, 2;
