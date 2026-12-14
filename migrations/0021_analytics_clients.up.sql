-- NXDOMAIN answers per client address (SPEC §19); rows of this kind are kept 30 days.
ALTER TABLE analytics_top_daily DROP CONSTRAINT analytics_top_daily_kind_check;
ALTER TABLE analytics_top_daily ADD CONSTRAINT analytics_top_daily_kind_check
    CHECK (kind IN ('queried', 'queried_grouped', 'nxdomain', 'servfail', 'nxdomain_clients'));
