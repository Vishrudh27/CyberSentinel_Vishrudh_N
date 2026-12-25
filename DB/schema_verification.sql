-- CyberSentinel - Sprint 1
-- Name: Vishrudh N
-- Batch: 9
-- S1-T5: Schema Verification

USE CyberSentinelDB;

-- Test 01: UNIQUE Constraint
-- Table: Analyst
-- Column: Email

-- Start transaction to preserve existing sample data
START TRANSACTION;

-- Test 01A: Insert a valid record with a unique email
-- Expected Result: Accepted

INSERT INTO Analyst (FirstName, LastName, Email)
VALUES ('Test', 'Analyst', 'test.analyst@aegis.example');

-- Verify the successfully inserted record

SELECT * FROM Analyst
WHERE Email = 'test.analyst@aegis.example';

-- Test 01B: Insert an invalid record with a duplicate email
-- Expected Result: Rejected (Error Code: 1062)

INSERT INTO Analyst (FirstName, LastName, Email)
VALUES ('Duplicate', 'Analyst', 'test.analyst@aegis.example');

-- Rollback to remove the temporary test record

ROLLBACK;

-- Test 02: CHECK Constraint
-- Table: LogSource
-- Column: Status

-- Start transaction to preserve existing sample data

START TRANSACTION;

-- Test 02A: Insert a valid record with an allowed status
-- Expected Result: Accepted

INSERT INTO LogSource
(ClientID, SourceName, SourceType, Status)
VALUES
(1, 'Test Firewall', 'Firewall', 'Active');

-- Verify the successfully inserted record

SELECT * FROM LogSource
WHERE SourceName = 'Test Firewall';

-- Test 02B: Insert an invalid record with an unsupported status
-- Expected Result: Rejected (Error Code: 3819)

INSERT INTO LogSource
(ClientID, SourceName, SourceType, Status)
VALUES
(1, 'Invalid Test Firewall', 'Firewall', 'Unknown');

-- Rollback to remove the temporary test record

ROLLBACK;

-- Test 03: CHECK Constraint
-- Table: SecurityEvent
-- Column: Severity

-- Start transaction to preserve existing sample data

START TRANSACTION;

-- Test 03A: Insert a valid record with an allowed severity
-- Expected Result: Accepted

INSERT INTO SecurityEvent
(SourceID, EventType, Severity, RawMessage, OccurredAt)
VALUES
(1, 'FailedLogin', 'High', 'Test authentication failure', NOW(6));

-- Verify the successfully inserted record

SELECT * FROM SecurityEvent
WHERE RawMessage = 'Test authentication failure';

-- Test 03B: Insert an invalid record with an unsupported severity
-- Expected Result: Rejected (Error Code: 3819)

INSERT INTO SecurityEvent
(SourceID, EventType, Severity, RawMessage, OccurredAt)
VALUES
(1, 'FailedLogin', 'Extreme', 'Invalid severity test', NOW(6));

-- Rollback to remove the temporary test record

ROLLBACK;

-- Test 04: CHECK Constraint
-- Table: CorrelationRule
-- Column: WindowSeconds

-- Start transaction to preserve existing sample data

START TRANSACTION;

-- Test 04A: Insert a valid record with a positive time window
-- Expected Result: Accepted

INSERT INTO CorrelationRule
(RuleName, PatternDescription, WindowSeconds, Active)
VALUES
('Test Correlation Rule', 'Test failed login pattern', 60, TRUE);

-- Verify the successfully inserted record

SELECT * FROM CorrelationRule
WHERE RuleName = 'Test Correlation Rule';

-- Test 04B: Insert an invalid record with a zero time window
-- Expected Result: Rejected (Error Code: 3819)

INSERT INTO CorrelationRule
(RuleName, PatternDescription, WindowSeconds, Active)
VALUES
('Invalid Correlation Rule', 'Invalid time window test', 0, TRUE);

-- Rollback to remove the temporary test record

ROLLBACK;

-- Test 05: CHECK Constraint
-- Table: CorrelationRule
-- Column: Active

-- Start transaction to preserve existing sample data

START TRANSACTION;

-- Test 05A: Insert a valid record with an allowed boolean value
-- Expected Result: Accepted

INSERT INTO CorrelationRule
(RuleName, PatternDescription, WindowSeconds, Active)
VALUES
('Test Active Rule', 'Test failed login pattern', 60, TRUE);

-- Verify the successfully inserted record

SELECT * FROM CorrelationRule
WHERE RuleName = 'Test Active Rule';

-- Test 05B: Insert an invalid record with an unsupported boolean value
-- Expected Result: Rejected (Error Code: 3819)

INSERT INTO CorrelationRule
(RuleName, PatternDescription, WindowSeconds, Active)
VALUES
('Invalid Active Rule', 'Invalid boolean value test', 60, 2);

-- Rollback to remove the temporary test record

ROLLBACK;
-- Test 06: CHECK Constraint
-- Table: Incident
-- Column: Severity

-- Start transaction to preserve existing sample data

START TRANSACTION;

-- Test 06A: Insert a valid record with an allowed severity
-- Expected Result: Accepted

INSERT INTO Incident
(ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID)
VALUES
(1, 1, 'High', NOW(6), 'Open', 1);

-- Verify the successfully inserted record

SELECT * FROM Incident
WHERE IncidentID = LAST_INSERT_ID();

-- Test 06B: Insert an invalid record with an unsupported severity
-- Expected Result: Rejected (Error Code: 3819)

INSERT INTO Incident
(ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID)
VALUES
(1, 1, 'Extreme', NOW(6), 'Open', 1);

-- Rollback to remove the temporary test record

ROLLBACK;

-- Test 07: CHECK Constraint
-- Table: Incident
-- Column: Status

-- Start transaction to preserve existing sample data

START TRANSACTION;

-- Test 07A: Insert a valid record with an allowed status
-- Expected Result: Accepted

INSERT INTO Incident
(ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID)
VALUES
(1, 1, 'High', NOW(6), 'Closed', 1);

-- Verify the successfully inserted record

SELECT * FROM Incident
WHERE IncidentID = LAST_INSERT_ID();

-- Test 07B: Insert an invalid record with an unsupported status
-- Expected Result: Rejected (Error Code: 3819)

INSERT INTO Incident
(ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID)
VALUES
(1, 1, 'High', NOW(6), 'Pending', 1);

-- Rollback to remove the temporary test record

ROLLBACK;

-- Test 08: DEFAULT Constraint
-- Table: LogSource
-- Column: Status

START TRANSACTION;

-- Test 08A: Insert without specifying Status
-- Expected Result: Status automatically becomes 'Active'

INSERT INTO LogSource
(ClientID, SourceName, SourceType)
VALUES
(1, 'Default Status Test', 'Firewall');

-- Verify the default value

SELECT * FROM LogSource
WHERE SourceID = LAST_INSERT_ID();

-- Test 08B: Insert with an explicit status
-- Expected Result: Status becomes 'Offline'

INSERT INTO LogSource
(ClientID, SourceName, SourceType, Status)
VALUES
(1, 'Explicit Status Test', 'Firewall', 'Offline');

-- Verify the explicitly provided value

SELECT * FROM LogSource
WHERE SourceID = LAST_INSERT_ID();

-- Rollback to remove temporary test records

ROLLBACK;

-- Test 09: DEFAULT Constraint
-- Table: CorrelationRule
-- Column: Active

START TRANSACTION;

-- Test 09A: Insert without specifying Active
-- Expected Result: Active automatically becomes TRUE (1)

INSERT INTO CorrelationRule
(RuleName, PatternDescription, WindowSeconds)
VALUES
('Default Active Test', 'Test failed login pattern', 60);

-- Verify the default value

SELECT * FROM CorrelationRule
WHERE RuleID = LAST_INSERT_ID();

-- Test 09B: Insert with an explicit boolean value
-- Expected Result: Active becomes FALSE (0)

INSERT INTO CorrelationRule
(RuleName, PatternDescription, WindowSeconds, Active)
VALUES
('Explicit Active Test', 'Test failed login pattern', 60, FALSE);

-- Verify the explicitly provided value

SELECT * FROM CorrelationRule
WHERE RuleID = LAST_INSERT_ID();

-- Rollback to remove temporary test records

ROLLBACK;
-- Test 10: DEFAULT Constraint
-- Table: Incident
-- Column: Status

START TRANSACTION;

-- Test 10A: Insert without specifying Status
-- Expected Result: Status automatically becomes 'Open'

INSERT INTO Incident
(ClientID, RuleID, Severity, RaisedAt, AssignedAnalystID)
VALUES
(1, 1, 'High', NOW(6), 1);

-- Verify the default value

SELECT * FROM Incident
WHERE IncidentID = LAST_INSERT_ID();

-- Test 10B: Insert with an explicit status
-- Expected Result: Status becomes 'Closed'

INSERT INTO Incident
(ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID)
VALUES
(1, 1, 'High', NOW(6), 'Closed', 1);

-- Verify the explicitly provided value

SELECT * FROM Incident
WHERE IncidentID = LAST_INSERT_ID();

-- Rollback to remove temporary test records

ROLLBACK;

-- Test 11: FOREIGN KEY Constraint
-- Table: LogSource
-- Column: ClientID

START TRANSACTION;

-- Test 11A: Insert with an existing ClientID
-- Expected Result: Accepted

INSERT INTO LogSource
(ClientID, SourceName, SourceType, Status)
VALUES
(1, 'Valid Client Test', 'Firewall', 'Active');

-- Verify the successfully inserted record

SELECT * FROM LogSource
WHERE SourceID = LAST_INSERT_ID();

-- Test 11B: Insert with a nonexistent ClientID
-- Expected Result: Rejected (Error Code: 1452)

INSERT INTO LogSource
(ClientID, SourceName, SourceType, Status)
VALUES
(999999, 'Invalid Client Test', 'Firewall', 'Active');

-- Rollback to remove the temporary test record

ROLLBACK;


-- Test 12: FOREIGN KEY Constraint
-- Table: SecurityEvent
-- Column: SourceID

START TRANSACTION;

-- Test 12A: Insert with an existing SourceID
-- Expected Result: Accepted

INSERT INTO SecurityEvent
(SourceID, EventType, Severity, RawMessage, OccurredAt)
VALUES
(1, 'FailedLogin', 'High', 'Valid source test', NOW(6));

-- Verify the successfully inserted record

SELECT * FROM SecurityEvent
WHERE EventID = LAST_INSERT_ID();

-- Test 12B: Insert with a nonexistent SourceID
-- Expected Result: Rejected (Error Code: 1452)

INSERT INTO SecurityEvent
(SourceID, EventType, Severity, RawMessage, OccurredAt)
VALUES
(999999, 'FailedLogin', 'High', 'Invalid source test', NOW(6));

-- Rollback to remove the temporary test record

ROLLBACK;

-- Test 13: FOREIGN KEY Constraint
-- Table: Incident
-- Column: ClientID

START TRANSACTION;

-- Test 13A: Insert with an existing ClientID
-- Expected Result: Accepted

INSERT INTO Incident
(ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID)
VALUES
(1, 1, 'High', NOW(6), 'Open', 1);

-- Verify the successfully inserted record

SELECT * FROM Incident
WHERE IncidentID = LAST_INSERT_ID();

-- Test 13B: Insert with a nonexistent ClientID
-- Expected Result: Rejected (Error Code: 1452)

INSERT INTO Incident
(ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID)
VALUES
(999999, 1, 'High', NOW(6), 'Open', 1);

-- Rollback to remove the temporary test record

ROLLBACK;

-- Test 14: FOREIGN KEY Constraint
-- Table: Incident
-- Column: RuleID

START TRANSACTION;

-- Test 14A: Insert with an existing RuleID
-- Expected Result: Accepted

INSERT INTO Incident
(ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID)
VALUES
(1, 1, 'High', NOW(6), 'Open', 1);

-- Verify the successfully inserted record

SELECT * FROM Incident
WHERE IncidentID = LAST_INSERT_ID();

-- Test 14B: Insert with a nonexistent RuleID
-- Expected Result: Rejected (Error Code: 1452)

INSERT INTO Incident
(ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID)
VALUES
(1, 999999, 'High', NOW(6), 'Open', 1);

-- Rollback to remove the temporary test record

ROLLBACK;

-- Test 15: FOREIGN KEY Constraint
-- Table: Incident
-- Column: AssignedAnalystID

START TRANSACTION;

-- Test 15A: Insert with an existing AnalystID
-- Expected Result: Accepted

INSERT INTO Incident
(ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID)
VALUES
(1, 1, 'High', NOW(6), 'Open', 1);

-- Verify the successfully inserted record

SELECT * FROM Incident
WHERE IncidentID = LAST_INSERT_ID();

-- Test 15B: Insert with a nonexistent AnalystID
-- Expected Result: Rejected (Error Code: 1452)

INSERT INTO Incident
(ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID)
VALUES
(1, 1, 'High', NOW(6), 'Open', 999999);

-- Test 15C: Insert an incident without an assigned analyst
-- Expected Result: Accepted

INSERT INTO Incident
(ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID)
VALUES
(1, 1, 'High', NOW(6), 'Open', NULL);

-- Verify the unassigned incident

SELECT * FROM Incident
WHERE IncidentID = LAST_INSERT_ID();

-- Rollback to remove temporary test records

ROLLBACK;

