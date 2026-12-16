-- Alert providers: custom signed webhook (default), Slack, Discord and Telegram.
-- Existing Discord/Slack incoming webhook rows are identified from their URL so
-- they start working without the operator re-creating them.
ALTER TABLE notification_channels DROP CONSTRAINT IF EXISTS notification_channel_kind;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS chat_id TEXT NOT NULL DEFAULT '';

UPDATE notification_channels
SET kind = 'discord'
WHERE kind = 'webhook'
  AND (url ILIKE '%discord.com/api/webhooks/%' OR url ILIKE '%discordapp.com/api/webhooks/%');

UPDATE notification_channels
SET kind = 'slack'
WHERE kind = 'webhook'
  AND url ILIKE '%hooks.slack.com/services/%';

UPDATE notification_channels SET kind = 'custom' WHERE kind = 'webhook';

ALTER TABLE notification_channels
    ADD CONSTRAINT notification_channel_kind
    CHECK (kind IN ('webhook', 'custom', 'slack', 'discord', 'telegram'));

COMMENT ON COLUMN notification_channels.chat_id IS
    'Telegram chat id when kind = telegram; empty for other providers.';
