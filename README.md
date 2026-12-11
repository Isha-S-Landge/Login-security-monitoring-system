# Login-security-monitoring-system
Login Security Monitoring System

A Java console application that records every login attempt in MySQL, detects repeated failed logins from the same IP address, raises a security alert, and temporarily blocks that IP. It follows the basic SOC pipeline: log, detect, alert, respond.

Tech stack: Java, JDBC, MySQL (MySQL Connector/J)

1. Problem

Brute-force attacks work by guessing passwords again and again. If login attempts are not recorded and analysed, nobody notices the attack until an account is compromised. This project shows, at small scale, how a monitoring system can notice and respond to that pattern.

2. What the system does
Records every login attempt (username, source IP, status, time) in a database table
Detects 3 failed logins from the same IP within 60 seconds as a suspected brute-force attack
Prints a security alert to the console
Blocks the offending IP for 2 minutes; the block expires on its own
Rejects attempts from a blocked IP before checking any password
Catches password spraying (one IP failing against several different accounts), because the rule counts failures per IP, not per account
Stores passwords as salted SHA-256 hashes
Uses prepared statements for all SQL to prevent SQL injection
3. Workflow
User login (username, password, IP)
        |
        v
Is the IP currently blocked? --yes--> log BLOCKED, reject
        | no
        v
Authentication: find user, verify hashed password
        |
        v
Login logger: save the attempt (SUCCESS / FAILED) in login_logs
        |
        v
Detection engine: 3 or more FAILED from this IP in the last 60 seconds?
        | yes
        v
Security alert (console) --> temporary IP block (blocked_ips, 2 minutes)
4. Database design
Table	Purpose
users	Employee accounts; password stored as salt:hash
login_logs	One row per login attempt, with status SUCCESS, FAILED or BLOCKED
blocked_ips	Blocked IP address and the time until which it is blocked
sql
CREATE TABLE users (
    id        INT AUTO_INCREMENT PRIMARY KEY,
    username  VARCHAR(50)  NOT NULL UNIQUE,
    password  VARCHAR(100) NOT NULL,
    role      VARCHAR(20)  DEFAULT 'passenger'
);

CREATE TABLE login_logs (
    id           INT PRIMARY KEY AUTO_INCREMENT,
    username     VARCHAR(100) NOT NULL,
    ip_address   VARCHAR(45)  NOT NULL,
    status       VARCHAR(20)  NOT NULL,
    attempt_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE blocked_ips (
    ip_address    VARCHAR(45) PRIMARY KEY,
    blocked_until DATETIME NOT NULL,
    reason        VARCHAR(100)
);

ip_address is the primary key of blocked_ips, so an IP can be blocked only once at a time. Blocking it again just extends the time.

5. Detection rule
sql
SELECT COUNT(*) FROM login_logs
WHERE ip_address = ?
  AND status = 'FAILED'
  AND attempt_time > NOW() - INTERVAL 60 SECOND;

If the count reaches 3, the system raises an alert and blocks the IP. This corresponds to MITRE ATT&CK T1110 (Brute Force) and the OWASP category Identification and Authentication Failures.

6. Project structure
src/
  DBConnection.java    opens the connection to MySQL
  SecurityDAO.java     all SQL: block check, credential check, logging, counting failures, blocking
  LoginMonitor.java    detection engine: block check, authenticate, log, count, alert, block
  PasswordUtil.java    salted SHA-256 hashing and verification
  Main.java            console menu with input validation
  SeedUsers.java       one-time script that creates the demo employee accounts
lib/
  mysql-connector-j-<version>.jar   (download separately, not committed)
7. Security design decisions
Decision	Reason
Prepared statements (? placeholders) for all SQL	Input is always treated as data, never as SQL, which prevents SQL injection
Salted SHA-256 password hashes	A stolen table does not reveal passwords; the salt makes identical passwords produce different hashes
Block check before the password check	A blocked attacker cannot keep guessing and learns nothing from the responses
One generic error message for wrong username and wrong password	Prevents user enumeration
Block by IP, not by account	Locking an account would let an attacker lock real users out on purpose
Temporary block that expires	Limits the harm when many users share one public IP
Input validation for empty fields	Bad input never reaches the log or the detection count
Constant-time hash comparison (MessageDigest.isEqual)	Avoids leaking information through comparison timing
8. Setup

Requirements: JDK 22 or newer, MySQL 8, MySQL Connector/J jar.

Create a database and the three tables using the SQL in section 4.
Download MySQL Connector/J and place the jar in the lib/ folder.
Open src/DBConnection.java and set the database URL, username and password for your own MySQL.
Create the demo accounts (run once):
java -cp "lib/*" src/SeedUsers.java

This creates emp101 to emp106 with passwords pass101 to pass106, stored as salted hashes.

Start the application:
java -cp "lib/*" src/Main.java

(On Windows use src\Main.java.)

9. Demo
Step	Input	Result
1	Empty username, password and IP	All fields are required.
2	emp101 with a wrong password from 192.168.1.50, three times within 60 seconds	Two failures, then on the third an ALERT: possible brute force from 192.168.1.50 ... line
3	emp101 with the correct password from 192.168.1.50	Too many attempts. This IP is temporarily blocked.
4	emp101 with the correct password from 192.168.1.20	Login successful. (the block only affects the attacker's IP)
5	Menu option 2	Recent log: FAILED, FAILED, FAILED, BLOCKED, SUCCESS
6	emp102, emp103, emp104 each with a wrong password from 10.0.0.9	Alert on the third attempt: password spraying is caught by the per-IP rule

Example alert:

2026-11-30T06:55:33 ALERT: possible brute force from 10.0.0.9 on account 'emp104'
(3 failed attempts in 60 seconds). IP blocked for 2 minutes.

Example log output:

id | username | ip           | status  | time
5  | emp101   | 192.168.1.50 | BLOCKED | 2026-11-29 06:01:22
4  | emp101   | 192.168.1.50 | BLOCKED | 2026-11-29 06:00:41
3  | emp101   | 192.168.1.50 | FAILED  | 2026-11-29 06:00:01
2  | emp101   | 192.168.1.50 | FAILED  | 2026-11-29 05:59:47
1  | emp101   | 192.168.1.50 | FAILED  | 2026-11-29 05:59:30
10. Limitations
The source IP address is typed in to simulate login events. A real system would read it from the web server or authentication logs; the detection logic would stay the same.
SHA-256 with a salt is fast, which helps attackers guess passwords. Production systems should use bcrypt or Argon2.
The thresholds (3 failures, 60 seconds, 2 minutes) are constants in the code.
Alerts go to the console and the login_logs table only. There is no email, file or dashboard alert.
The alert names the account from the triggering attempt, not every account the IP targeted.
It is a console demonstration, not a production monitoring tool.
11. Future improvements
Replace SHA-256 with bcrypt or Argon2
Read the real client IP from web server or authentication logs
Make thresholds configurable
Send alerts by email or show them on a dashboard
List every account targeted by a blocked IP in the alert
Add multi-factor authentication and rate limiting
Read database credentials from environment variables instead of the source code
12. What I learned
Detection needs logging first: no log, no detection
Prepared statements and password hashing solve different problems; both are needed
Security is layered: input validation, safe queries, hashing, monitoring and response work together
Even simple detection rules need careful choices about what to count, over what window, and what to do afterwards
13. Author

Isha Landge | Electronics and Telecommunication Engineering, Yeshwantrao Chavan College of Engineering, Nagpur GitHub: github.com/Isha-S-Landge | LinkedIn: linkedin.com/in/isha-landge
