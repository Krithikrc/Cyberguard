from flask import Flask, render_template, request, jsonify, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_migrate import Migrate
from flask_moment import Moment
from flask_mail import Mail, Message
from typing import Dict, Any, List, Optional
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import os
import sys
import json
import requests
import base64
from dotenv import load_dotenv

# Add the project root to Python path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from models.threat_analyzer import ThreatAnalyzer
from chat_faq import FAQS, get_faq_response

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(24)
# Ensure the instance folder exists
import os
os.makedirs('instance', exist_ok=True)

# Configure SQLite to use the instance folder
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{os.path.join(os.getcwd(), "instance", "cyberguard.db").replace("\\", "/")}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Email configuration
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'krithikrc.24@gmail.com'  # Your Gmail address
app.config['MAIL_PASSWORD'] = os.getenv('GMAIL_PASSWORD')  # App password from environment variable
app.config['MAIL_DEFAULT_SENDER'] = 'krithikrc.24@gmail.com'

# Initialize extensions
db = SQLAlchemy(app)
migrate = Migrate(app, db)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
moment = Moment(app)
mail = Mail(app)

# Initialize threat analyzer
threat_analyzer = ThreatAnalyzer()

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128))
    date_created = db.Column(db.DateTime, default=datetime.utcnow)
    threats = db.relationship('Threat', backref='user', lazy=True)

class Threat(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    input_type = db.Column(db.String(20))
    input_content = db.Column(db.Text)
    status = db.Column(db.String(20), default='safe')  # 'safe' or 'threat'
    threat_type = db.Column(db.String(100), default='safe')
    confidence = db.Column(db.Float, default=0.0)  # Confidence level
    threat_details = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    def get_details(self):
        """Parse and return threat details as a dictionary"""
        try:
            return json.loads(self.threat_details) if self.threat_details else {}
        except json.JSONDecodeError:
            return {}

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

# Add Feedback model
class Feedback(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    subject = db.Column(db.String(100))
    message = db.Column(db.Text)
    contact_email = db.Column(db.String(120))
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
    # If user doesn't have a date_created, set it to now
    if not hasattr(current_user, 'date_created') or not current_user.date_created:
        current_user.date_created = datetime.utcnow()
        db.session.commit()
        
    return render_template('dashboard.html')

@app.route('/api/threats/recent')
@login_required
def recent_threats():
    # Get user's recent threats (last 10)
    threats = Threat.query.filter_by(user_id=current_user.id)\
        .order_by(Threat.timestamp.desc())\
        .limit(10)\
        .all()
    
    # Convert threats to dictionary format for JSON response
    threats_data = [{
        'id': threat.id,
        'input_type': threat.input_type,
        'input_content': threat.input_content,
        'threat_type': threat.threat_type,
        'confidence': threat.confidence,
        'timestamp': threat.timestamp.isoformat()
    } for threat in threats]
    
    return jsonify(threats_data)

@app.route('/api/threats/<int:threat_id>')
@login_required
def get_threat(threat_id):
    # Get specific threat details
    threat = Threat.query.filter_by(id=threat_id, user_id=current_user.id).first_or_404()
    
    # Get related threats (same input content)
    related_threats = Threat.query.filter(
        Threat.input_content == threat.input_content,
        Threat.id != threat.id,
        Threat.user_id == current_user.id
    ).order_by(Threat.timestamp.desc()).limit(5).all()
    
    # Format the response
    threat_data = {
        'id': threat.id,
        'input_type': threat.input_type,
        'input_content': threat.input_content,
        'threat_type': threat.threat_type,
        'confidence': threat.confidence,
        'timestamp': threat.timestamp.isoformat(),
        'details': threat.get_details(),
        'related_threats': [{
            'id': t.id,
            'threat_type': t.threat_type,
            'timestamp': t.timestamp.isoformat()
        } for t in related_threats]
    }
    
    return jsonify(threat_data)

@app.route('/threat_history')
@login_required
def threat_history():
    page = request.args.get('page', 1, type=int)
    per_page = 10
    
    # Get filter parameters
    status_filter = request.args.get('status', 'all')
    date_from = request.args.get('date_from')
    date_to = request.args.get('date_to')
    
    # Start building the query
    query = Threat.query.filter_by(user_id=current_user.id)
    
    # Apply status filter
    if status_filter and status_filter != 'all':
        query = query.filter(Threat.status == status_filter)
    
    # Apply date filters
    if date_from:
        try:
            from_date = datetime.strptime(date_from, '%Y-%m-%d')
            query = query.filter(Threat.timestamp >= from_date)
        except ValueError:
            pass  # Ignore invalid date format
    
    if date_to:
        try:
            to_date = datetime.strptime(date_to, '%Y-%m-%d')
            # Add one day to include the entire end date
            to_date = to_date.replace(hour=23, minute=59, second=59)
            query = query.filter(Threat.timestamp <= to_date)
        except ValueError:
            pass  # Ignore invalid date format
            
    # Order by timestamp descending (newest first)
    query = query.order_by(Threat.timestamp.desc())
    
    # Paginate results
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    
    # Get unique status values for filter dropdown
    status_values = db.session.query(Threat.status)\
                            .filter(Threat.user_id == current_user.id)\
                            .distinct()\
                            .all()
    
    # Handle AJAX requests
    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({
            'checks': [{
                'id': t.id,
                'input_type': t.input_type,
                'input_content': t.input_content[:100] + '...' if t.input_content and len(t.input_content) > 100 else t.input_content,
                'status': t.status,
                'threat_type': t.threat_type,
                'confidence': t.confidence,
                'timestamp': t.timestamp.strftime('%Y-%m-%d %H:%M')
            } for t in pagination.items],
            'has_next': pagination.has_next,
            'has_prev': pagination.has_prev,
            'page': pagination.page,
            'pages': pagination.pages,
        })
    
    # For regular page load, render the template
    return render_template('threat_history.html', 
                         checks=pagination.items,
                         pagination=pagination,
                         status_values=[s[0] for s in status_values],
                         current_filters={
                             'threat_type': threat_type,
                             'date_from': date_from,
                             'date_to': date_to
                         })

def analyze_with_virustotal(content, input_type):
    try:
        api_key = os.getenv('VIRUSTOTAL_API')
        if not api_key:
            return {'status': 'error', 'message': 'VirusTotal API key not configured'}
            
        if input_type == 'url':
            url = f"https://www.virustotal.com/api/v3/urls"
            headers = {'x-apikey': api_key}
            data = {'url': content}
            response = requests.post(url, headers=headers, data=data)
            if response.status_code == 200:
                return response.json()
            
        elif input_type == 'file':
            url = f"https://www.virustotal.com/api/v3/files"
            headers = {'x-apikey': api_key}
            files = {'file': ('sample', content)}
            response = requests.post(url, headers=headers, files=files)
            if response.status_code == 200:
                return response.json()
                
        return {'status': 'error', 'message': 'VirusTotal analysis failed'}
        
    except Exception as e:
        return {'status': 'error', 'message': f'Error with VirusTotal: {str(e)}'}

def search_web_for_threat(content, input_type):
    try:
        search_query = f"{content} threat analysis security risks"
        results = []
        
        # Simulate web search (in production, use a real web search API)
        for i in range(3):
            results.append({
                'title': f"Search Result {i+1} for {content}",
                'snippet': f"Analysis of potential threats related to {content}",
                'url': f"https://example.com/threat/{i}"
            })
            
        return {
            'status': 'success',
            'results': results
        }
        
    except Exception as e:
        return {'status': 'error', 'message': f'Web search failed: {str(e)}'}

@app.route('/chat', methods=['POST'])
@login_required
def chat():
    try:
        from google.generativeai import ChatSession
        
        message = request.json.get('message', '')
        
        if not message:
            return jsonify({'error': 'No message provided'}), 400
            
        # Check if message is about a known threat type
        faq_response = get_faq_response(message)
        if faq_response:
            response_text = f"""
            Definition: {faq_response['definition']}
            
            Prevention Tips:
            - {faq_response['prevention'][0]}
            - {faq_response['prevention'][1]}
            - {faq_response['prevention'][2]}
            - {faq_response['prevention'][3]}
            - {faq_response['prevention'][4]}
            
            How CyberGuard Helps:
            {faq_response['cyberguard']}
            """
            security_response = response_text
        else:
            # Initialize Gemini chat session
            chat = ChatSession(model='gemini-pro')
            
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
            'status': 'success',
            'response': security_response,
            'timestamp': datetime.utcnow().isoformat()
        })
    except Exception as e:
        error_msg = f"Error processing chat request: {str(e)}"
        print(f"Chat error: {error_msg}")  # Log the error
        return jsonify({
            'status': 'error',
            'error': 'Failed to get response from chat system. Please try again later.'
        }), 500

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
    chat_history = ChatHistory.query.filter_by(user_id=current_user.id) \
        .order_by(ChatHistory.timestamp.desc()) \
        .limit(5) \
        .all()
    
    return render_template('help_support.html', 
        contact_emails=contact_emails, 
        faqs=faqs,
        chat_history=chat_history
    )

@app.route('/api/feedback/recent')
@login_required
def recent_feedback():
    """Get the user's most recent feedback submissions"""
    try:
        feedbacks = Feedback.query.filter_by(user_id=current_user.id)\
            .order_by(Feedback.timestamp.desc())\
            .limit(5)\
            .all()
        
        feedback_list = [{
            'id': fb.id,
            'subject': fb.subject,
            'message': fb.message,
            'timestamp': fb.timestamp.isoformat(),
            'contact_email': fb.contact_email
        } for fb in feedbacks]
        
        return jsonify(feedback_list)
    except Exception as e:
        print(f"Error fetching recent feedback: {str(e)}")
        return jsonify({'error': 'Failed to fetch recent feedback'}), 500

@app.route('/submit_feedback', methods=['POST'])
@login_required
def submit_feedback():
    try:
        data = request.json
        subject = data.get('subject', 'No Subject')
        message = data.get('message', '')
        contact_email = data.get('contact_email', current_user.email)
        
        # Save feedback to database
        feedback = Feedback(
            user_id=current_user.id,
            subject=subject,
            message=message,
            contact_email=contact_email
        )
        db.session.add(feedback)
        db.session.commit()
        
        # Prepare and send email
        support_email = 'krithikrc.24@gmail.com'
        msg = Message(
            subject=f"[CyberGuard Feedback] {subject}",
            sender=app.config['MAIL_DEFAULT_SENDER'],
            recipients=[support_email],
            reply_to=contact_email
        )
        
        # Email body with feedback details
        msg.body = f"""
        New Feedback Received:
        
        From: {current_user.username} ({current_user.email})
        Contact Email: {contact_email}
        Subject: {subject}
        
        Message:
        {message}
        
        ---
        This is an automated message from CyberGuard.
        """
        
        # Send email
        mail.send(msg)
        
        return jsonify({
            'status': 'success',
            'message': 'Feedback submitted successfully. Thank you for your input!'
        })
    except Exception as e:
        print(f"Error submitting feedback: {str(e)}")
        return jsonify({
            'status': 'error',
            'message': 'Failed to submit feedback. Please try again later.'
        }), 500

@app.route('/threat_history', methods=['POST'])
@login_required
def add_threat():
    try:
        # Get JSON data from request
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400

        # Validate required fields
        required_fields = ['input_type', 'input_content', 'threat_type', 'threat_details']
        missing_fields = [field for field in required_fields if field not in data]
        if missing_fields:
            return jsonify({
                'error': f'Missing required fields: {", ".join(missing_fields)}'
            }), 400

        # Create new threat record
        threat = Threat(
            user_id=current_user.id,
            input_type=data['input_type'],
            input_content=data['input_content'],
            threat_type=data['threat_type'],
            confidence=data.get('confidence', 0.0),
            threat_details=json.dumps(data['threat_details']) if isinstance(data['threat_details'], dict) else data['threat_details']
        )
        
        db.session.add(threat)
        db.session.commit()

        return jsonify({
            'status': 'success',
            'message': 'Threat history recorded successfully',
            'threat_id': threat.id
        })

    except Exception as e:
        db.session.rollback()
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/analyze', methods=['POST'])
@login_required
def analyze():
    """Analyze content for threats with quick response time."""
    try:
        # Handle both form data and JSON requests
        if request.is_json:
            data = request.get_json()
            input_type = data.get('type')
            content = data.get('content')
        else:
            input_type = request.form.get('type')
            content = request.form.get('content')
            
            # Handle file uploads for non-JSON requests
            if input_type in ['file', 'image', 'qrcode'] and 'file' in request.files:
                file = request.files['file']
                if file and file.filename:
                    # For simplicity, just read the file content for text analysis
                    content = file.read().decode('utf-8', errors='ignore')
                else:
                    return jsonify({
                        'success': False,
                        'error': 'No file uploaded'
                    }), 400
        
        # Basic validation
        if not input_type or content is None:
            return jsonify({
                'success': False,
                'error': 'Missing required fields: type and content are required'
            }), 400
            
        # Simple content validation
        if isinstance(content, str) and not content.strip():
            return jsonify({
                'success': False,
                'error': 'Content cannot be empty'
            }), 400
        
        # Analyze the content using our threat analyzer
        analysis = threat_analyzer.analyze(input_type, content)
        
        # Prepare the result
        result = {
            'is_threat': analysis['is_threat'],
            'threat_type': analysis['threat_type'],
            'confidence': analysis['confidence'],
            'details': {
                'message': analysis['details'].get('message', 'Content analyzed'),
                'recommendation': analysis['details'].get('recommendation', 'No specific recommendation.'),
                'content_preview': analysis['details'].get('content_preview', str(content)[:500] if content else None),
                'checked_at': datetime.utcnow().isoformat()
            }
        }
        
        # Log all checks in the threat history
        try:
            # Prepare check details
            status = 'threat' if analysis['is_threat'] else 'safe'
            check_details = {
                'message': analysis['details'].get('message', 'Content checked'),
                'content_preview': str(content)[:500] if content else None,
                'input_type': input_type,
                'checked_at': datetime.utcnow().isoformat(),
                'status': status,
                'analysis_details': analysis['details']
            }
            
            # Create and save the check record
            check = Threat(
                user_id=current_user.id,
                input_type=input_type,
                input_content=str(content)[:500] if content else None,
                status=status,
                threat_type=analysis['threat_type'],
                confidence=analysis['confidence'],
                threat_details=json.dumps(check_details),
                timestamp=datetime.utcnow()
            )
            db.session.add(check)
            db.session.commit()
        except Exception as e:
            # If saving fails, log but don't fail the request
            app.logger.error(f"Failed to save check: {str(e)}")
            db.session.rollback()
        
        # Return the analysis result immediately
        return jsonify({
            'success': True,
            'result': result
        })
        
    except Exception as e:
        # If any other error occurs, return a safe response
        app.logger.error(f"Error in analyze endpoint: {str(e)}")
        return jsonify({
            'success': False,
            'error': 'An error occurred during analysis',
            'result': {
                'is_threat': False,
                'threat_type': 'safe',
                'confidence': 0.0,
                'details': {
                    'message': 'Content appears to be safe',
                    'recommendation': 'No threats detected. This content appears to be safe.'
                }
            }
        }), 500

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
    
    # Get user's threat history
    threats = Threat.query.filter_by(user_id=current_user.id).order_by(Threat.timestamp.desc()).all()
    
    # Define contact emails
    contact_emails = [
        'krithikrc.24@gmail.com',
        'sreekiranreddy05@gmail.com',
        'gvasanthbabu9@gmail.com'
    ]
    
    return render_template('profile.html', 
                         threats=threats,
                         contact_emails=contact_emails)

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
