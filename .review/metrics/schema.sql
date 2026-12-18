-- Tables over the metrics records that the policy-gate job stores (see .review/scripts/metrics.py).
-- Run each statement in the Athena workgroup petclinic-review.

CREATE DATABASE IF NOT EXISTS petclinic_review;

CREATE EXTERNAL TABLE IF NOT EXISTS petclinic_review.runs (
  commit_sha string, run_id string, pr int, recorded_at timestamp,
  base string, merge_commit string, tier string,
  allowed boolean, enforced boolean, fast_path boolean, required_approvals int,
  deny array<string>, warn array<string>,
  policy_version string, standards_version string,
  gates_result string, panel_ran boolean, missing_seats array<string>,
  test_only boolean, test_admitted boolean,
  files_changed int, lines_added int, lines_deleted int, changed_lines int,
  agent_authored boolean, provenance_complete boolean, agents array<string>, author_models array<string>,
  important int, minor int, needs_human int,
  reported int, grouped_duplicates int, rejected_by_judge int, discarded_unanchored int
)
ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe'
WITH SERDEPROPERTIES ('ignore.malformed.json' = 'true')
LOCATION 's3://petclinic-gated-review-findings-427978331970/findings/_metrics/runs/';

CREATE EXTERNAL TABLE IF NOT EXISTS petclinic_review.seats (
  commit_sha string, run_id string, pr int, recorded_at timestamp,
  seat string, model string, author_family string,
  input_tokens bigint, output_tokens bigint,
  reported int, accepted int, needs_human int, rejected int
)
ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe'
WITH SERDEPROPERTIES ('ignore.malformed.json' = 'true')
LOCATION 's3://petclinic-gated-review-findings-427978331970/findings/_metrics/seats/';

CREATE EXTERNAL TABLE IF NOT EXISTS petclinic_review.findings (
  commit_sha string, run_id string, pr int, recorded_at timestamp, tier string,
  seat string, model string, severity string, origin string,
  status string, verdict string, confidence double, judge_model string,
  file string, line int, title string, also_reported_by array<string>
)
ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe'
WITH SERDEPROPERTIES ('ignore.malformed.json' = 'true')
LOCATION 's3://petclinic-gated-review-findings-427978331970/findings/_metrics/findings/';
