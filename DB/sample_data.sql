-- CyberSentinel - Sprint 1
-- Name: Vishrudh N
-- Batch: 9
-- S1-T4: Sample Data Insertion

USE CyberSentinelDB;

-- Table 1: Client

INSERT INTO Client (CompanyName)
VALUES
('Crestline Bank'),
('NovaCare Hospitals'),
('Vertex Technologies'),
('SwiftRoute Logistics'),
('TitanForge Industries'),
('NexWave Telecom'),
('UrbanCart Retail'),
('Horizon Energy'),
('SecureLife Insurance'),
('SkyBridge Airlines');

SELECT * FROM Client;

SELECT COUNT(*) AS TotalClients
FROM Client;

-- Table 2: LogSource

INSERT INTO LogSource
(ClientID, SourceName, SourceType, Status)
VALUES
(1, 'Bank Authentication Server', 'Authentication Server', 'Active'),
(2, 'Hospital Database Server', 'Database Server', 'Active'),
(3, 'Corporate Firewall', 'Firewall', 'Active'),
(4, 'Logistics VPN Gateway', 'VPN Gateway', 'Active'),
(5, 'Factory Endpoint Monitor', 'Endpoint Security', 'Active'),
(6, 'Telecom Core Router', 'Network Router', 'Offline'),
(7, 'Retail Web Server', 'Web Server', 'Active'),
(8, 'Energy SCADA Gateway', 'SCADA Gateway', 'Offline'),
(9, 'Insurance Email Gateway', 'Email Gateway', 'Suppressed'),
(10, 'Aviation Network IDS', 'IDS', 'Active');

SELECT * FROM LogSource;

SELECT COUNT(*) AS TotalLogSources
FROM LogSource;

SELECT
    ls.SourceID,
    c.CompanyName,
    ls.SourceName,
    ls.SourceType,
    ls.Status
FROM LogSource ls
JOIN Client c
ON ls.ClientID = c.ClientID;

-- Table 3: Analyst

INSERT INTO Analyst (FirstName, LastName, Email)
VALUES
('Arjun', 'Kumar', 'arjun.kumar@aegis.example'),
('Priya', 'Sharma', 'priya.sharma@aegis.example'),
('Rahul', 'Verma', 'rahul.verma@aegis.example'),
('Sneha', 'Reddy', 'sneha.reddy@aegis.example'),
('Karthik', 'Rajan', 'karthik.rajan@aegis.example'),
('Divya', 'Menon', 'divya.menon@aegis.example'),
('Vikram', 'Singh', 'vikram.singh@aegis.example'),
('Ananya', 'Iyer', 'ananya.iyer@aegis.example'),
('Sanjay', 'Patel', 'sanjay.patel@aegis.example'),
('Meera', 'Nair', 'meera.nair@aegis.example');

SELECT * FROM Analyst;

SELECT COUNT(*) AS TotalAnalysts
FROM Analyst;

-- Table 4: SecurityEvent

INSERT INTO SecurityEvent
(SourceID, EventType, Severity, RawMessage, OccurredAt)

SELECT
    ls.SourceID,

    CASE
        WHEN n.EventNo <= 5 THEN
            CASE ls.SourceID
                WHEN 1 THEN 'LoginSuccess'
                WHEN 2 THEN 'DatabaseLogin'
                WHEN 3 THEN 'ConnectionAllowed'
                WHEN 4 THEN 'VPNConnected'
                WHEN 5 THEN 'EndpointScan'
                WHEN 6 THEN 'NetworkTraffic'
                WHEN 7 THEN 'HTTPRequest'
                WHEN 8 THEN 'DeviceHeartbeat'
                WHEN 9 THEN 'EmailReceived'
                WHEN 10 THEN 'TrafficMonitored'
            END
        ELSE
            CASE ls.SourceID
                WHEN 1 THEN 'FailedLogin'
                WHEN 2 THEN 'UnauthorizedAccess'
                WHEN 3 THEN 'PortScan'
                WHEN 4 THEN 'SuspiciousVPNLogin'
                WHEN 5 THEN 'MalwareDetected'
                WHEN 6 THEN 'DDoSDetected'
                WHEN 7 THEN 'SQLInjectionAttempt'
                WHEN 8 THEN 'UnauthorizedConnection'
                WHEN 9 THEN 'PhishingDetected'
                WHEN 10 THEN 'SuspiciousTraffic'
            END
    END,

    CASE
        WHEN n.EventNo <= 5 THEN 'Low'
        WHEN n.EventNo <= 10 THEN 'Medium'
        WHEN n.EventNo <= 17 THEN 'High'
        ELSE 'Critical'
    END,

    CONCAT(
        ls.SourceName, ': ',
        CASE
            WHEN n.EventNo <= 5 THEN
                'Normal system activity recorded'
            ELSE
                CASE ls.SourceID
                    WHEN 1 THEN 'Repeated authentication failure'
                    WHEN 2 THEN 'Unauthorized database access attempt'
                    WHEN 3 THEN 'Multiple destination ports scanned'
                    WHEN 4 THEN 'Suspicious VPN authentication attempt'
                    WHEN 5 THEN 'Potential malware signature detected'
                    WHEN 6 THEN 'Abnormal network traffic volume detected'
                    WHEN 7 THEN 'Suspicious SQL input detected'
                    WHEN 8 THEN 'Unauthorized device connection detected'
                    WHEN 9 THEN 'Suspicious phishing email identified'
                    WHEN 10 THEN 'Abnormal network traffic detected'
                END
        END,
        ' | Event sequence: ', n.EventNo
    ),

    CASE
        WHEN ls.Status = 'Offline' THEN
            TIMESTAMPADD(SECOND, n.EventNo,
                NOW(6) - INTERVAL 1 DAY)
        WHEN ls.Status = 'Suppressed' THEN
            TIMESTAMPADD(SECOND, n.EventNo,
                NOW(6) - INTERVAL 1 HOUR)
        ELSE
            TIMESTAMPADD(SECOND, n.EventNo,
                NOW(6) - INTERVAL 1 MINUTE)
    END

FROM LogSource ls

CROSS JOIN
(
    SELECT 1 AS EventNo
    UNION ALL SELECT 2
    UNION ALL SELECT 3
    UNION ALL SELECT 4
    UNION ALL SELECT 5
    UNION ALL SELECT 6
    UNION ALL SELECT 7
    UNION ALL SELECT 8
    UNION ALL SELECT 9
    UNION ALL SELECT 10
    UNION ALL SELECT 11
    UNION ALL SELECT 12
    UNION ALL SELECT 13
    UNION ALL SELECT 14
    UNION ALL SELECT 15
    UNION ALL SELECT 16
    UNION ALL SELECT 17
    UNION ALL SELECT 18
    UNION ALL SELECT 19
    UNION ALL SELECT 20
) n

WHERE ls.SourceID BETWEEN 1 AND 10

ORDER BY ls.SourceID, n.EventNo;

SELECT * FROM SecurityEvent;
SELECT COUNT(*) AS TotalSecurityEvents
FROM SecurityEvent;

-- Table 5: CorrelationRule

INSERT INTO CorrelationRule
(RuleName, PatternDescription, WindowSeconds, Active)
VALUES
('Brute Force Detection',
 '5 or more FailedLogin events from the same source',
 60, TRUE),

('Unauthorized Database Access',
 '3 or more UnauthorizedAccess events from the same source',
 60, TRUE),

('Port Scan Detection',
 '5 or more PortScan events from the same source',
 30, TRUE),

('Suspicious VPN Activity',
 '3 or more SuspiciousVPNLogin events from the same source',
 60, TRUE),

('Malware Detection',
 '2 or more MalwareDetected events from the same source',
 30, TRUE),

('DDoS Detection',
 '5 or more DDoSDetected events from the same source',
 30, TRUE),

('SQL Injection Detection',
 '3 or more SQLInjectionAttempt events from the same source',
 60, TRUE),

('Unauthorized SCADA Access',
 '3 or more UnauthorizedConnection events from the same source',
 60, TRUE),

('Phishing Detection',
 '3 or more PhishingDetected events from the same source',
 120, FALSE),

('Suspicious Traffic Detection',
 '5 or more SuspiciousTraffic events from the same source',
 60, TRUE);


SELECT * FROM CorrelationRule;
SELECT COUNT(*) AS TotalRules
FROM CorrelationRule;


-- Table 6: Incident

INSERT INTO Incident
(ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID)
VALUES
(1, 1, 'Critical',
 (SELECT MAX(OccurredAt) FROM SecurityEvent WHERE SourceID = 1),
 'Open', 1),

(2, 2, 'High',
 (SELECT MAX(OccurredAt) FROM SecurityEvent WHERE SourceID = 2),
 'Closed', 2),

(3, 3, 'Medium',
 (SELECT MAX(OccurredAt) FROM SecurityEvent WHERE SourceID = 3),
 'Closed', 3),

(4, 4, 'High',
 (SELECT MAX(OccurredAt) FROM SecurityEvent WHERE SourceID = 4),
 'Open', 4),

(5, 5, 'Critical',
 (SELECT MAX(OccurredAt) FROM SecurityEvent WHERE SourceID = 5),
 'Open', 1),

(6, 6, 'Critical',
 (SELECT MAX(OccurredAt) FROM SecurityEvent WHERE SourceID = 6),
 'Closed', 5),

(7, 7, 'High',
 (SELECT MAX(OccurredAt) FROM SecurityEvent WHERE SourceID = 7),
 'Open', NULL),

(8, 8, 'Critical',
 (SELECT MAX(OccurredAt) FROM SecurityEvent WHERE SourceID = 8),
 'Closed', 6),

(10, 10, 'High',
 (SELECT MAX(OccurredAt) FROM SecurityEvent WHERE SourceID = 10),
 'Open', 2),

(1, 1, 'Medium',
 (SELECT MIN(OccurredAt) FROM SecurityEvent
  WHERE SourceID = 1 AND EventType = 'FailedLogin')
  + INTERVAL 4 SECOND,
 'Open', NULL);
 
 SELECT * FROM Incident; 
SELECT COUNT(*) AS TotalIncidents
FROM Incident;

-- verify all foreign keys 

SELECT
    i.IncidentID,
    c.CompanyName,
    cr.RuleName,
    i.Severity,
    i.Status,
    CONCAT(a.FirstName, ' ', a.LastName) AS AnalystName,
    i.RaisedAt
FROM Incident i
JOIN Client c
ON i.ClientID = c.ClientID
JOIN CorrelationRule cr
ON i.RuleID = cr.RuleID
LEFT JOIN Analyst a
ON i.AssignedAnalystID = a.AnalystID;

SELECT 'Client' AS TableName, COUNT(*) AS TotalRecords
FROM Client

UNION ALL

SELECT 'LogSource', COUNT(*) FROM LogSource

UNION ALL

SELECT 'Analyst', COUNT(*) FROM Analyst

UNION ALL

SELECT 'SecurityEvent', COUNT(*) FROM SecurityEvent

UNION ALL

SELECT 'CorrelationRule', COUNT(*) FROM CorrelationRule

UNION ALL

SELECT 'Incident', COUNT(*) FROM Incident;