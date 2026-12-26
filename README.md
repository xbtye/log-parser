# LogsEntry: Sample Authentication Log Parser

This beginner project parses a generated authentication log and summarizes successful and failed login attempts.

## Ethics and scope

Scanning or attacking systems you do not own or have written permission to test is illegal. This project uses only generated sample logs; do not use it to access or test systems without authorization.

## Run

```bash
python logsentry.py
```

To parse another log file, pass its path:

```bash
python logs.py path/to/auth.log
```

Each valid line must use this format:

```text
2026-12-10 09:15:00 username=alex ip=192.168.1.10 status=SUCCESS
```

Lines that do not match are counted and skipped.


## Internship

This project was built during the remote [cybersecurity internship](https://www.skill-me-intern.in/internships/cybersecurity?utm_source=github&utm_medium=readme&utm_campaign=project_readme) at [SkillMe](https://www.skill-me-intern.in/?utm_source=github&utm_medium=readme). Each weekly milestone was reviewed and approved by the SkillMe team.

[![SkillMe cybersecurity internship](https://img.shields.io/static/v1?label=SkillMe&message=cybersecurity%20internship&color=4f46e5)](https://www.skill-me-intern.in/portfolio.html?student_id=1996)

Verified Proof of Work: https://www.skill-me-intern.in/portfolio.html?student_id=1996
