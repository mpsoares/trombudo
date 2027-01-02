-- Run once per schema under Database:AutoMigrate or apply directly before a managed deployment.
BEGIN;
SELECT pg_advisory_xact_lock(728391050);
CREATE TABLE IF NOT EXISTS job_runs (
    "Id" uuid PRIMARY KEY,
    "JobName" text NOT NULL,
    "Trigger" text NOT NULL,
    "StartedAt" timestamptz NOT NULL,
    "FinishedAt" timestamptz,
    "Status" text NOT NULL,
    "DurationMs" bigint,
    "ItemsProcessed" integer NOT NULL DEFAULT 0,
    "ErrorMessage" text,
    "TraceParent" text
);
ALTER TABLE job_runs ADD COLUMN IF NOT EXISTS "TraceParent" text;
CREATE INDEX IF NOT EXISTS ix_job_runs_started ON job_runs ("StartedAt" DESC);
CREATE INDEX IF NOT EXISTS ix_job_runs_name_started ON job_runs ("JobName", "StartedAt" DESC);

-- Existing producers supply one event type per route and keep writing through TrombaDbContext.
-- The database supplies routing and identity for both existing rows and new transactions.
-- An existing column keeps its old rule, so it is dropped when it does not know the newest event type, and built again below.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
               WHERE a.attrelid = 'outbox_messages'::regclass AND a.attname = 'Destination'
                   AND (pg_get_expr(d.adbin, d.adrelid) NOT LIKE '%UserEmail%'
                        OR pg_get_expr(d.adbin, d.adrelid) NOT LIKE '%SystemAdvisoryMatched%AzureDevOps%'
                        OR pg_get_expr(d.adbin, d.adrelid) NOT LIKE '%AiPrReviewCompleted%AzureDevOpsPrComment%'
                        OR pg_get_expr(d.adbin, d.adrelid) NOT LIKE '%AiReviewFindingTicket%'
                        OR pg_get_expr(d.adbin, d.adrelid) NOT LIKE '%GitHubIssue%'
                        OR pg_get_expr(d.adbin, d.adrelid) NOT LIKE '%GitHubPrComment%'
                        OR pg_get_expr(d.adbin, d.adrelid) NOT LIKE '%NewAdvisoryAlert%')) THEN
        ALTER TABLE outbox_messages DROP COLUMN "Destination";
    END IF;
END $$;
ALTER TABLE outbox_messages
    ADD COLUMN IF NOT EXISTS "Destination" text GENERATED ALWAYS AS (
        CASE WHEN "EventType" IN ('NewCriticalFinding', 'EpssSpike', 'KnownExploited') AND "PayloadJson"->>'destination' = 'Portal' THEN 'Portal'
             WHEN "EventType" = 'SystemAdvisoryMatched' AND "PayloadJson"->>'destination' = 'AzureDevOps' THEN 'AzureDevOps'
             WHEN "EventType" = 'AiPrReviewCompleted' AND "PayloadJson"->>'destination' = 'GitHub' THEN 'GitHubPrComment'
             WHEN "EventType" IN ('IncidentTicket', 'NewCriticalFinding', 'EpssSpike', 'KnownExploited', 'AiReviewFindingTicket', 'SystemAdvisoryMatched')
                  AND "PayloadJson"->>'destination' = 'GitHub' THEN 'GitHubIssue'
             WHEN "EventType" = 'AiPrReviewCompleted' THEN 'AzureDevOpsPrComment'
             WHEN "EventType" IN ('IncidentTicket', 'NewCriticalFinding', 'EpssSpike', 'KnownExploited', 'AiReviewFindingTicket') THEN 'AzureDevOps'
             WHEN "EventType" IN ('SlaAtRisk', 'SlaBreached', 'SuppressionRequested', 'SuppressionExpiringSoon',
                                   'WeeklyExecutiveDigest', 'SystemAdvisoryMatched', 'CraDeadline', 'NewAdvisoryAlert') THEN 'Portal'
             WHEN "EventType" IN ('EmailReminder', 'AccountEmail', 'UserEmail') THEN 'Email'
             ELSE 'Unsupported' END
    ) STORED,
    ADD COLUMN IF NOT EXISTS "IdempotencyKey" text GENERATED ALWAYS AS (
        COALESCE("DeduplicationKey", "Id"::text)
    ) STORED,
    ADD COLUMN IF NOT EXISTS "MaxAttempts" integer NOT NULL DEFAULT 5,
    ADD COLUMN IF NOT EXISTS "Status" text NOT NULL DEFAULT 'Pending'
        CHECK ("Status" IN ('Pending','Processing','Sent','DeadLetter')),
    ADD COLUMN IF NOT EXISTS "TraceParent" text;
CREATE UNIQUE INDEX IF NOT EXISTS ix_outbox_destination_key ON outbox_messages ("Destination", "IdempotencyKey");
CREATE INDEX IF NOT EXISTS ix_outbox_status_due ON outbox_messages ("Status", "NextAttemptAt");
UPDATE outbox_messages SET "Status" = 'Sent' WHERE "ProcessedAt" IS NOT NULL AND "Status" <> 'Sent';
UPDATE outbox_messages SET "Status" = 'DeadLetter', "LastError" = 'Previous attempts exhausted'
    WHERE "Status" = 'Pending' AND "AttemptCount" >= "MaxAttempts";
COMMIT;
