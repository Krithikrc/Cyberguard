from setuptools import setup, find_packages

setup(
    name='cyberguard',
    version='0.1.0',
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        'Flask==2.3.3',
        'Flask-SQLAlchemy==3.0.5',
        'Flask-Login==0.6.2',
        'Flask-Migrate==4.0.5',
        'python-magic==0.4.27',
        'PyPDF2==3.0.1',
        'python-docx==1.2.0',
        'openpyxl==3.1.5',
        'opencv-python==4.8.1.78',
        'pytesseract==0.3.10',
        'requests==2.31.0',
        'beautifulsoup4==4.12.2',
        'Pillow==10.1.0',
        'qrcode==7.4.2'
    ],
    entry_points={
        'console_scripts': [
            'cyberguard=cyberguard.app:main'
        ]
    }
)
