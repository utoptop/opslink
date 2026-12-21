-- Separate Cloudflare account_id from region so providers do not overload region.
ALTER TABLE ws_cloud_accounts ADD COLUMN account_id TEXT NOT NULL DEFAULT '';
UPDATE ws_cloud_accounts
SET account_id = region, region = ''
WHERE provider = 'cloudflare' AND region != '' AND account_id = '';
