# VENOM — AI-Powered SOC Assistant

VENOM is a Python-based AI assistant and defensive cybersecurity
log-analysis project built for cybersecurity learning and SOC practice.

## Features

### AI Assistant
- Gemini AI integration
- Conversation history
- Bengali, Hindi and English interaction

### Voice Assistant
- Speech-to-text
- Text-to-speech
- Voice-based AI interaction

### SOC Modules
- SSH failed-login detection
- Incident correlation
- Threat hunting
- Severity classification
- MITRE ATT&CK mapping
- Investigation history
- Incident response recommendations
- SOC dashboard
- Incident report generation

### Utilities
- Localhost-only network scanning
- SHA-256 file hashing
- Network information
- Battery information
- Notes and date/time commands

## Technology
- Python
- Termux / Android
- Gemini API
- Linux command-line tools
- MITRE ATT&CK

## Installation

Clone the repository:

```bash
git clone https://github.com/AtanuManna2003/VENOM.git
cd VENOM
```

## Run

Run `python venom.py` to start VENOM. Type `help` to see commands.

## SOC Commands

- `soc help` - Show commands
- `soc status` - Check modules
- `soc dashboard` - View authentication dashboard
- `soc overview` - View unified SOC overview
- `soc scan` - Analyze login attempts
- `soc report` - Generate incident report
- `soc hunt` - Perform threat hunting
- `soc correlate` - Correlate incidents
- `soc response` - Get response recommendations
- `soc investigations` - View investigation history
- `soc export` - Export SOC summary

## Security Limitations

- Uses sample authentication logs for analysis.
- Severity scores are educational heuristics.
- MITRE ATT&CK mappings are analytical suggestions.
- Live monitoring is limited to the configured local log source.
- Incident response provides recommendations only; no automatic blocking.
- This is an educational prototype, not a production SIEM.

## Author

Developed as a cybersecurity learning and portfolio project.
