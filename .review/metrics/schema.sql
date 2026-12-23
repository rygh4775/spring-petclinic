-- Tables over the metrics records that the policy-gate job stores (see .review/scripts/metrics.py).
-- Run each statement in the Athena workgroup petclinic-review. Every table is dropped and created again, so a
-- changed definition always reaches the catalog; the tables are external, so dropping one keeps its records.
-- A renamed column reads the JSON key of the same name: rewrite the stored records with the new key first.

CREATE DATABASE IF NOT EXISTS petclinic_review;

DROP TABLE IF EXISTS petclinic_review.runs;

CREATE EXTERNAL TABLE petclinic_review.runs (
  commit_sha string, run_id string, pr int, recorded_at timestamp,
  base string, merge_commit string, tier string,
  allowed boolean, enforced boolean, fast_path boolean, required_approvals int,
  deny array<string>, warn array<string>,
  policy_version string, standards_version string,
  gates_result string, panel_ran boolean, missing_review_agents array<string>,
  test_only boolean, test_admitted boolean,
  files_changed int, lines_added int, lines_deleted int, changed_lines int,
  agent_authored boolean, provenance_complete boolean, agents array<string>, author_models array<string>,
  important int, minor int, needs_human int,
  reported int, grouped_duplicates int, rejected_by_judge int, discarded_unanchored int
)
ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe'
WITH SERDEPROPERTIES ('ignore.malformed.json' = 'true')
LOCATION 's3://petclinic-gated-review-findings-427978331970/findings/_metrics/runs/';

DROP TABLE IF EXISTS petclinic_review.review_agents;

CREATE EXTERNAL TABLE petclinic_review.review_agents (
  commit_sha string, run_id string, pr int, recorded_at timestamp,
  review_agent string, model string, author_family string,
  input_tokens bigint, output_tokens bigint,
  reported int, accepted int, needs_human int, rejected int
)
ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe'
WITH SERDEPROPERTIES ('ignore.malformed.json' = 'true')
LOCATION 's3://petclinic-gated-review-findings-427978331970/findings/_metrics/review_agents/';

DROP TABLE IF EXISTS petclinic_review.findings;

CREATE EXTERNAL TABLE petclinic_review.findings (
  commit_sha string, run_id string, pr int, recorded_at timestamp, tier string,
  review_agent string, model string, severity string, origin string,
  status string, verdict string, confidence double, judge_model string,
  file string, line int, also_reported_by array<string>
)
ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe'
WITH SERDEPROPERTIES ('ignore.malformed.json' = 'true')
LOCATION 's3://petclinic-gated-review-findings-427978331970/findings/_metrics/findings/';
