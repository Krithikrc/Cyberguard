# CyberGuard - Advanced Threat Detection System

CyberGuard is an advanced threat detection system that helps users analyze potential threats in various forms of content including text, URLs, files, images, and QR codes. It provides comprehensive threat analysis and maintains a history of detected threats for registered users.

## Features

- Multi-format threat detection (text, URL, file, image, QR code)
- Advanced threat analysis with VirusTotal integration
- User authentication and profile management
- Threat history tracking for registered users
- Chat support with AI-powered responses
- FAQ system
- Day/Night theme support
- Modern and responsive UI
- Comprehensive internet search and content analysis
- Machine learning-based threat detection
- Detailed threat history with automatic updates

## Requirements

- Python 3.8 or higher
- pip (Python package manager)
- Git (for cloning repository)

## Setup Instructions

1. Clone the repository:
```bash
git clone https://github.com/yourusername/cyberguard.git
cd cyberguard
```

2. Create a virtual environment (recommended):
```bash
python -m venv venv
```

3. Activate the virtual environment:
- On Windows:
```bash
venv\Scripts\activate
```
- On Unix or MacOS:
```bash
source venv/bin/activate
```

4. Install project dependencies:
```bash
pip install -r requirements.txt
```

5. Set up environment variables:
Create a `.env` file in the root directory with the following content:
```
FLASK_APP=app.py
FLASK_ENV=development
SECRET_KEY=your-secret-key-here
VIRUSTOTAL_API=your_virustotal_api_key
GEMINI_API=your_gemini_api_key
```

6. Initialize the database:
```bash
flask db init
flask db migrate
flask db upgrade
```

7. Run the application:
```bash
flask run
```

The application will be available at `http://localhost:5000`

## Project Structure

```
cyberguard/
├── app.py              # Main application file
├── requirements.txt    # Project dependencies
├── .env                # Environment variables
├── models/            # Machine learning models
│   └── threat_analyzer.py
├── static/
│   ├── css/
│   │   └── style.css  # Custom styles
│   └── js/
│       ├── main.js    # Client-side JavaScript
│       └── chat.js    # Chat support JavaScript
├── templates/         # HTML templates
│   ├── base.html      # Base template
│   ├── dashboard.html # Main dashboard
│   ├── login.html     # Login page
│   ├── register.html  # Registration page
│   └── profile.html   # User profile page
└── migrations/        # Database migrations
```

## Usage

1. Visit the application homepage
2. Register or login to access full features
3. Use the threat detection system to analyze content
4. View threat history in the dashboard
5. Use chat support for questions and assistance
6. Manage your profile settings

## Security Notes

- All user data is encrypted
- API keys are securely stored in environment variables
- Input validation is implemented to prevent injection attacks
- Secure password hashing is used for authentication
- Comprehensive threat detection with ML models
- Automatic threat history updates

## Troubleshooting

1. If you encounter database errors:
```bash
flask db upgrade
```

2. If you encounter API key errors:
- Check your `.env` file for correct API keys
- Verify API keys are not expired
- Check API rate limits

3. If you encounter installation errors:
- Ensure Python 3.8 or higher is installed
- Use a virtual environment
- Install dependencies one by one to identify problematic packages

## Contributing

1. Fork the repository
2. Create your feature branch
3. Commit your changes
4. Push to the branch
5. Create a new Pull Request

## License

This project is licensed under the MIT License - see the LICENSE file for details
