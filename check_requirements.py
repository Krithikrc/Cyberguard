import importlib
import sys
import subprocess
from packaging.version import parse
import importlib.metadata

# List of required packages from requirements.txt
required_packages = {
    'flask': 'flask',
    'flask-sqlalchemy': 'flask-sqlalchemy',
    'flask-login': 'flask-login',
    'flask-wtf': 'flask-wtf',
    'python-dotenv': 'python-dotenv',
    'requests': 'requests',
    'pillow': 'pillow',
    'python-magic': 'python-magic',
    'google-generativeai': 'google-generativeai',
    'qrcode': 'qrcode',
    'beautifulsoup4': 'beautifulsoup4',
    'python-whois': 'python-whois',
    'pytesseract': 'pytesseract',
    'numpy': 'numpy',
    'pandas': 'pandas',
    'scikit-learn': 'scikit-learn',
    'joblib': 'joblib',
    'urllib3': 'urllib3',
    'scipy': 'scipy',
    'matplotlib': 'matplotlib',
    'opencv-python': 'opencv-python',
    'nltk': 'nltk',
    'spacy': 'spacy',
    'wordcloud': 'wordcloud',
    'tensorflow': 'tensorflow',
    'keras': 'keras',
    'dnspython': 'dnspython',
    'googlesearch-python': 'googlesearch-python',
    'dnslib': 'dnslib',
    'sqlalchemy': 'sqlalchemy',
    'werkzeug': 'werkzeug',
    'flask-migrate': 'flask-migrate',
    'alembic': 'alembic',
    'psycopg2-binary': 'psycopg2-binary',
    'email-validator': 'email-validator',
    'flask-mail': 'flask-mail',
    'flask-caching': 'flask-caching',
    'flask-testing': 'flask-testing',
    'pytest': 'pytest',
    'pytest-cov': 'pytest-cov',
    'coverage': 'coverage',
    'black': 'black',
    'flake8': 'flake8',
    'isort': 'isort',
    'pre-commit': 'pre-commit',
    'mypy': 'mypy',
    'sphinx': 'sphinx',
    'sphinx-rtd-theme': 'sphinx-rtd-theme',
    'pytest-flask': 'pytest-flask',
    'pytest-mock': 'pytest-mock'
}

# Check each package
missing_packages = []
for display_name, pkg_name in required_packages.items():
    try:
        # Try using importlib.metadata first
        importlib.metadata.distribution(pkg_name)
        print(f"✅ {display_name}")
    except importlib.metadata.PackageNotFoundError:
        try:
            # Try importing the package
            importlib.import_module(pkg_name)
            print(f"✅ {display_name}")
        except ImportError:
            try:
                # Try checking with pip list as fallback
                result = subprocess.run(['pip', 'list'], capture_output=True, text=True)
                installed_packages = result.stdout.split('\n')
                for line in installed_packages:
                    if line.startswith(pkg_name):
                        print(f"✅ {display_name}")
                        break
                else:
                    missing_packages.append(display_name)
                    print(f"❌ {display_name}")
            except Exception as e:
                missing_packages.append(display_name)
                print(f"❌ {display_name}")

if missing_packages:
    print("\n⚠️ Missing packages:")
    for pkg in missing_packages:
        print(f"- {pkg}")
else:
    print("\n✅ All required packages are installed!")
