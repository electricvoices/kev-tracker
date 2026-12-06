-- 1. Top 10 vendors by exploited CVE count
SELECT vendor, COUNT(*) AS cves
FROM kevs
GROUP BY vendor
ORDER BY cves DESC, vendor ASC LIMIT 10;

-- 2. Ransomware rate by vendor (vendors with 10+ CVEs)
SELECT vendor, COUNT(*) AS cves,
    COUNT(*) FILTER (WHERE ransomware_known) AS ransomware,
    ROUND(COUNT(*) FILTER (WHERE ransomware_known) * 100.0 / COUNT(*), 1) AS pct
FROM kevs
GROUP BY vendor HAVING COUNT(*) >= 10
ORDER BY pct DESC, vendor ASC LIMIT 10;

-- 3. Top 10 weaknesses (CWEs) and their ransomware use
SELECT c.cwe, COUNT(*) AS cves,
    COUNT(*) FILTER (WHERE k.ransomware_known) AS ransomware
FROM kev_cwes c
JOIN kevs k ON k.cve_id = c.cve_id
GROUP BY c.cwe
ORDER BY cves DESC, c.cwe ASC LIMIT 10;

-- 4. CVEs added per year
SELECT DATE_TRUNC('year', date_added)::date AS year,
    COUNT(*) AS added,
    COUNT(*) FILTER (WHERE ransomware_known) AS ransomware
FROM kevs
GROUP BY year
ORDER BY year ASC;

-- 5. CVEs added in the last 30 days
SELECT cve_id,
    vendor,
    product,
    date_added,
    due_date,
    ransomware_known
FROM kevs
WHERE date_added >= CURRENT_DATE - INTERVAL '30 days'
ORDER BY date_added DESC, cve_id ASC;

-- Save the custom view
CREATE OR REPLACE VIEW recent_kevs AS
SELECT cve_id,
    vendor,
    product,
    date_added,
    due_date,
    ransomware_known
FROM kevs
WHERE date_added >= CURRENT_DATE - INTERVAL '30 days';
-- Count the new view's rows
SELECT COUNT(*) FROM recent_kevs;
-- Sorted
SELECT * FROM recent_kevs
ORDER BY date_added DESC, cve_id ASC LIMIT 3;
-- Grant access to the query for read-only user
GRANT SELECT ON recent_kevs TO dashboard_reader;
-- Test that the custom view is applicable to read-only users
SET ROLE dashboard_reader;
SELECT * FROM recent_kevs;
RESET ROLE;


