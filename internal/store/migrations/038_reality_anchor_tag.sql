-- 038: единый тег REALITY-якоря для install.sh, doctor и balancer.
UPDATE inbounds SET tag='vless-reality'
WHERE tag='preset-reality'
  AND NOT EXISTS (SELECT 1 FROM inbounds AS canonical WHERE canonical.tag='vless-reality');
UPDATE clients SET protocols=REPLACE(protocols,'"preset-reality"','"vless-reality"')
WHERE protocols LIKE '%"preset-reality"%';
UPDATE squads SET inbounds=REPLACE(inbounds,'"preset-reality"','"vless-reality"')
WHERE inbounds LIKE '%"preset-reality"%';
