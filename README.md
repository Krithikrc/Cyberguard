# CyberGuard

A web-based application for analyzing potential security threats in text, URLs, files, images, and QR codes.

## Overview 

CyberGuard is a Python-based web application designed to help users analyze different types of content for potential security threats. It provides a web interface for submitting content and viewing analysis results.

The application includes user authentication, threat analysis components, a dashboard, and threat history functionality.

Developed as an academic project during the third year of B.Tech in Computer Science and Engineering.

## Features

- **User Authentication:** Registration and login functionality.
- **Text Analysis:** Analyze text for potentially suspicious content.
- **URL Analysis:** Analyze URLs for potential security threats.
- **File Analysis:** Submit files for threat analysis.
- **Image Analysis:** Analyze images using image-processing and classification components.
- **QR Code Analysis:** Support for QR code analysis.
- **Threat History:** Access recorded threat analysis results.
- **Dashboard:** A central interface for accessing application functionality.
- **FAQ Support:** Frequently asked questions and support information.

## Technology Stack

| Category | Technologies |
|---|---|
| Backend | Python, Flask |
| Frontend | HTML, CSS, JavaScript |
| Database / ORM | SQLAlchemy |
| Machine Learning | Scikit-learn |
| External Security Service | VirusTotal API |

## Application Screenshots

Screenshots of the application will be added here.

## Project Structure

```text
CyberGuard/
│
├── app.py
├── app_new.py
├── requirements.txt
├── setup.py
│
├── models/
│   ├── safe_analyzer.py
│   ├── threat_analyzer.py
│   └── threat_patterns.py
│
├── utils/
│   ├── content_extractor.py
│   └── domain_analyzer.py
│
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── profile.html
│   └── ...
│
├── static/
│   ├── css/
│   └── js/
│
└── migrations/
```

## Requirements

- Python 3.8 or higher
- pip
- Git

## Installation and Setup 

### 1. Clone the repository

```bash
git clone https://github.com/Krithikrc/Cyberguard.git
cd Cyberguard
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

### 3. Activate the virtual environment

**Windows:**

```bash
venv\Scripts\activate
```

**Linux / macOS:**

```bash
source venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Configure environment variables

Create a `.env` file in the project root directory and configure the required API credentials.

Refer to `.env.example` for the configuration template.

Do not upload your `.env` file or actual API keys to GitHub.

### 6. Run the application

```bash
python app.py
```

Open the local address displayed in the terminal to access the application.

## Usage

1. Open the application in your browser.
2. Register or log in.
3. Access the available threat analysis functionality.
4. Submit supported content for analysis.
5. Review the analysis results and available threat history.

## Limitations

- Analysis results depend on the detection methods and data available to the application.
- External API-based functionality requires valid API credentials and internet connectivity.
- Detection results should be treated as indicators rather than a guarantee that content is safe or malicious.

## Future Improvements

- Improve threat detection methods.
- Expand supported threat analysis capabilities.
- Improve analysis reporting and result presentation.
- Enhance application usability and interface design.
