from flask import Flask, render_template, request, jsonify, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_migrate import Migrate
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import os
import json
import requests
from dotenv import load_dotenv
from models.threat_analyzer import ThreatAnalyzer

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(24)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///cyberguard.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)
migrate = Migrate(app, db)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# Initialize threat analyzer
threat_analyzer = ThreatAnalyzer()

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128))
    threats = db.relationship('Threat', backref='user', lazy=True)

class Threat(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    input_type = db.Column(db.String(20))
    input_content = db.Column(db.Text)
    threat_type = db.Column(db.String(100))
    threat_details = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class FAQ(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    question = db.Column(db.Text, nullable=False)
    answer = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(50))

class ChatHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    message = db.Column(db.Text, nullable=False)
    response = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        user = User.query.filter_by(email=request.form['email']).first()
        if user and check_password_hash(user.password_hash, request.form['password']):
            login_user(user)
            return redirect(url_for('dashboard'))
        flash('Invalid email or password')
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        user = User(
            username=request.form['username'],
            email=request.form['email'],
            password_hash=generate_password_hash(request.form['password'])
        )
        db.session.add(user)
        db.session.commit()
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/dashboard')
@login_required
def dashboard():
    threats = Threat.query.filter_by(user_id=current_user.id).order_by(Threat.timestamp.desc()).all()
    return render_template('dashboard.html', threats=threats)

@app.route('/analyze', methods=['POST'])
def analyze():
    try:
        data = request.json
        input_type = data.get('type')
        content = data.get('content')
        
        # Handle file uploads
        if input_type == 'file':
            file = request.files.get('file')
            if not file:
                return jsonify({'status': 'error', 'message': 'No file uploaded'}), 400
            content = file.read()
        
        # Handle image uploads
        elif input_type == 'image':
            file = request.files.get('image')
            if not file:
                return jsonify({'status': 'error', 'message': 'No image uploaded'}), 400
            content = file.read()
            content = f'data:image/png;base64,{base64.b64encode(content).decode()}'
        
        # Analyze based on input type
        if input_type == 'text':
            result = threat_analyzer.analyze_text(content)
        elif input_type == 'url':
            result = threat_analyzer.analyze_url(content)
        elif input_type == 'file':
            result = threat_analyzer.analyze_file(content)
        elif input_type == 'image':
            result = threat_analyzer.analyze_image(content)
        elif input_type == 'qrcode':
            result = threat_analyzer.analyze_qrcode(content)
        else:
            return jsonify({'status': 'error', 'message': 'Invalid input type'}), 400
        
        # Store in database if user is logged in
        if current_user.is_authenticated:
            threat = Threat(
                user_id=current_user.id,
                input_type=input_type,
                input_content=content if input_type != 'image' else 'Image file',
                threat_type=result['threat_type'],
                threat_details=json.dumps(result['details'])
            )
            db.session.add(threat)
            db.session.commit()
        
        return jsonify({
            'status': 'success',
            'threat_type': result['threat_type'],
            'details': result['details'],
            'confidence': result.get('confidence', 0.9)
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/chat', methods=['POST'])
@login_required
def chat():
    try:
        from google.generativeai import ChatSession
        
        # Initialize Gemini chat session
        chat = ChatSession(model='gemini-pro')
        
        message = request.json.get('message', '')
        
        # Add comprehensive security context
        context = """
        You are CyberGuard, a cybersecurity expert and threat detection system. Your main focus is to:
        1. Analyze potential threats in text, URLs, files, and images
        2. Provide detailed security analysis and recommendations
        3. Explain threat detection results and mitigation strategies
        4. Answer questions about cybersecurity and threat detection
        5. Offer technical insights into security vulnerabilities
        
        When analyzing threats, consider:
        - Common attack vectors (phishing, malware, XSS, SQL injection)
        - Security best practices
        - Potential impact and risk levels
        - Prevention and mitigation strategies
        - Industry standards and compliance requirements
        
        Always provide clear, actionable advice and avoid false positives.
        """
        
        # Send message with context
        response = chat.send_message(
            message,
            context=context
        )
        
        # Format response to be more security-focused
        security_response = format_security_response(response.text)
        
        # Save chat history
        chat_history = ChatHistory(
            user_id=current_user.id,
            message=message,
            response=security_response,
            timestamp=datetime.utcnow()
        )
        db.session.add(chat_history)
        db.session.commit()
        
        return jsonify({
            'response': security_response,
            'timestamp': datetime.utcnow().isoformat()
        })
    except Exception as e:
        error_msg = f"Error processing chat request: {str(e)}"
        return jsonify({'error': error_msg}), 500

# Helper function to format Gemini responses for security context
def format_security_response(response):
    # Add security-specific context to the response
    security_context = """
    Remember to:
    1. Focus on security implications
    2. Provide concrete threat detection examples
    3. Offer actionable security recommendations
    4. Use technical cybersecurity terminology
    5. Reference specific threat detection patterns
    """
    
    # Format response with security context
    formatted_response = f"{response}\n\n{security_context}"
    return formatted_response

@app.route('/help_support')
@login_required
def help_support():
    # Get contact emails from environment variables
    contact_emails = [
        os.getenv('SUPPORT_EMAIL_1', 'krithikrc.24@gmail.com'),
        os.getenv('SUPPORT_EMAIL_2', 'sreekiranr9@gmail.com'),
        os.getenv('SUPPORT_EMAIL_3', 'gvasanthbabuo5@gmail.com')
    ]
    
    # Get FAQs from database
    faqs = FAQ.query.all()
    
    # Get recent chat history
    chat_history = ChatHistory.query.filter_by(user_id=current_user.id).order_by(ChatHistory.timestamp.desc()).limit(5).all()
    
    return render_template('help_support.html', 
        contact_emails=contact_emails, 
        faqs=faqs,
        chat_history=chat_history
    )

@app.route('/submit_feedback', methods=['POST'])
@login_required
def submit_feedback():
    data = request.json
    feedback = Feedback(
        user_id=current_user.id,
        subject=data.get('subject', ''),
        message=data.get('message', ''),
        contact_email=data.get('contact_email', '')
    )
    db.session.add(feedback)
    db.session.commit()
    return jsonify({'status': 'success'})

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    if request.method == 'POST':
        current_user.username = request.form.get('username', current_user.username)
        current_user.email = request.form.get('email', current_user.email)
        
        if request.form.get('password'):
            current_user.password_hash = generate_password_hash(request.form['password'])
        
        db.session.commit()
        flash('Profile updated successfully')
        return redirect(url_for('profile'))
    
    return render_template('profile.html')

@app.route('/logout')
def logout():
    logout_user()
    return redirect(url_for('index'))

@app.route('/guest_mode')
def guest_mode():
    # Create temporary guest user session
    if not current_user.is_authenticated:
        # Create a temporary guest user
        guest = User(
            username='guest_' + str(datetime.utcnow().timestamp()),
            email='guest_' + str(datetime.utcnow().timestamp()) + '@temp.com',
            password_hash='guest'  # Dummy hash since we won't use password
        )
        db.session.add(guest)
        db.session.commit()
        login_user(guest)
    return redirect(url_for('dashboard'))

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
