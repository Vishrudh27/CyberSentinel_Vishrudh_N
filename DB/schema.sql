CREATE DATABASE CyberSentinelDB;

USE CyberSentinelDB;

CREATE TABLE Client (
    ClientID INT PRIMARY KEY AUTO_INCREMENT,
    CompanyName VARCHAR(100) NOT NULL
);

CREATE TABLE LogSource (
    SourceID INT PRIMARY KEY AUTO_INCREMENT,
    ClientID INT NOT NULL,
    SourceName VARCHAR(100) NOT NULL,
    SourceType VARCHAR(30) NOT NULL,
    Status VARCHAR(20) NOT NULL DEFAULT 'Active',

    FOREIGN KEY (ClientID) REFERENCES Client(ClientID),

    CHECK (Status IN ('Active', 'Offline', 'Suppressed'))
);

CREATE TABLE Analyst (
    AnalystID INT PRIMARY KEY AUTO_INCREMENT,
    FirstName VARCHAR(50) NOT NULL,
    LastName VARCHAR(50) NOT NULL,
    Email VARCHAR(100) NOT NULL UNIQUE
);

CREATE TABLE SecurityEvent (
    EventID BIGINT PRIMARY KEY AUTO_INCREMENT,
    SourceID INT NOT NULL,
    EventType VARCHAR(50) NOT NULL,
    Severity VARCHAR(20) NOT NULL,
    RawMessage VARCHAR(500) NOT NULL,
    OccurredAt DATETIME(6) NOT NULL,

    FOREIGN KEY (SourceID) REFERENCES LogSource(SourceID),

    CHECK (Severity IN ('Low', 'Medium', 'High', 'Critical'))
);

CREATE TABLE CorrelationRule (
    RuleID INT PRIMARY KEY AUTO_INCREMENT,
    RuleName VARCHAR(100) NOT NULL,
    PatternDescription VARCHAR(300) NOT NULL,
    WindowSeconds INT NOT NULL,
    Active BOOLEAN NOT NULL DEFAULT TRUE,

    CHECK (WindowSeconds > 0),
    CHECK (Active IN (TRUE, FALSE))
);

CREATE TABLE Incident (
    IncidentID INT PRIMARY KEY AUTO_INCREMENT,
    ClientID INT NOT NULL,
    RuleID INT NOT NULL,
    Severity VARCHAR(20) NOT NULL,
    RaisedAt DATETIME(6) NOT NULL,
    Status VARCHAR(20) NOT NULL DEFAULT 'Open',
    AssignedAnalystID INT,

    FOREIGN KEY (ClientID) REFERENCES Client(ClientID),
    FOREIGN KEY (RuleID) REFERENCES CorrelationRule(RuleID),
    FOREIGN KEY (AssignedAnalystID) REFERENCES Analyst(AnalystID),

    CHECK (Severity IN ('Low', 'Medium', 'High', 'Critical')),
    CHECK (Status IN ('Open', 'Closed'))
);

SHOW TABLES;
DESC Client;
DESC LogSource;
DESC Analyst;
DESC SecurityEvent;
DESC CorrelationRule;
DESC Incident;