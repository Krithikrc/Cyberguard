import os
import json
import requests
import numpy as np
import pandas as pd
from PIL import Image
import pytesseract
import qrcode
from bs4 import BeautifulSoup
import whois
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler
import googlesearch
from urllib.parse import urlparse, urljoin
import re
import dns.resolver
import socket
from datetime import datetime
import sys
from pathlib import Path

# Add the parent directory to path to import utils
sys.path.append(str(Path(__file__).parent.parent))
from utils.domain_analyzer import DomainAnalyzer

class ThreatAnalyzer:
    # Class-level variables for better performance (initialized once)
    URL_SHORTENERS = {
        'bit.ly', 'goo.gl', 'tinyurl.com', 't.co', 'ow.ly', 'is.gd', 'buff.ly',
        'adf.ly', 'cutt.ly', 'shorturl.at', 'tiny.cc', 'bit.do', 'rebrand.ly',
        'shorte.st', 'soo.gd', 's2r.io', 'clk.sh', 'cutt.us', 'shorturl.com',
        'tiny.one', 'short.to', 'bc.vc', 'sh.st', 'v.gd', 'x.co', 't2m.io',
        'rb.gy', 'bitly.com'
    }
    
    SUSPICIOUS_TLDS = {
        '.xyz', '.top', '.gq', '.ml', '.tk', '.cf', '.ga', '.gdn', '.loan',
        '.gift', '.work', '.stream', '.download', '.win', '.bid', '.date',
        '.online', '.site', '.webcam', '.party', '.click', '.link', '.bid',
        '.win', '.vip', '.work', '.tech', '.space', '.press', '.website', '.host'
    }
    
    # Cache for domain reputation checks
    _domain_cache = {}
    
    def __init__(self):
        # Initialize models with fallback to training if not found
        try:
            self.text_model = self.load_model('models/text_classifier.pkl')
            self.url_model = self.load_model('models/url_classifier.pkl')
        except Exception as e:
            print(f"Error loading models: {e}")
            print("Training new models...")
            from train_models import train_and_save_model
            train_and_save_model('models/text_classifier.pkl', 'text')
            train_and_save_model('models/url_classifier.pkl', 'url')
            self.text_model = self.load_model('models/text_classifier.pkl')
            self.url_model = self.load_model('models/url_classifier.pkl')
        
        # Initialize vectorizers
        self.text_vectorizer = TfidfVectorizer(max_features=1000)
        self.url_vectorizer = TfidfVectorizer(max_features=500)
        
        # Initialize scalers
        self.text_scaler = StandardScaler()
        self.url_scaler = StandardScaler()
        
        # Initialize threat indicators
        self._init_threat_indicators()
    
    def _init_threat_indicators(self):
        """Initialize threat indicators for better performance"""
        self.THREAT_INDICATORS = {
            'phishing': set([
                'login', 'signin', 'verify', 'account', 'security', 'update',
                'confirm', 'billing', 'payment', 'paypal', 'bank', 'chase', 'wellsfargo',
                'account.verify', 'secure-', 'webscr-', 'login-verify', 'signin-verify',
                'account-confirm', 'account-update', 'account-verify', 'account-login',
                'account-signin', 'account-security', 'account-billing', 'account-payment',
                'password', 'credential', 'ssn', 'social', 'security', 'personal', 'info',
                'verification', 'authenticate', 'authorize', 'identity', 'profile'
            ]),
            'spam': set([
                'win', 'prize', 'winner', 'selected', 'congratulations', 'free',
                'gift', 'offer', 'discount', 'sale', 'limited', 'exclusive', 'deal',
                'promotion', 'bonus', 'reward', 'voucher', 'coupon', 'giveaway',
                'sweepstakes', 'lottery', 'jackpot', 'award', 'claim', 'winning',
                'winprize', 'winnumber', 'winnernumber', 'winnernumbers', 'winningnumbers'
            ]),
            'clickbait': set([
                'shocking', 'unbelievable', 'amazing', 'incredible', 'mind-blowing',
                'you-wont-believe', 'mind=blown', 'jaw-dropping', 'viral', 'trending',
                'breaking', 'gone-wrong', 'gone-sexual', 'huge-mistake', 'huge-problem',
                'huge-announcement', 'huge-news', 'huge-update', 'huge-change', 'huge-discovery'
            ]),
            'clickjack': set([
                'click-here', 'click-now', 'click-to-continue', 'click-to-see-more',
                'click-to-watch', 'click-to-view', 'click-to-read-more', 'click-to-unlock',
                'click-to-reveal', 'click-to-see-image', 'click-to-see-video',
                'click-to-see-photos', 'click-to-see-pictures', 'click-to-see-gallery'
            ]),
            'prank': set([
                'prank', 'joke', 'funny', 'lol', 'haha', 'gotcha', 'just-kidding',
                'practical-joke', 'april-fools', 'made-you-look', 'fooled-you', 'tricked-you',
                'psych', 'sike', 'only-messing', 'only-joking', 'not-serious', 'just-messing'
            ])
        }

    def load_model(self, model_path):
        """Load pre-trained ML model"""
        try:
            import joblib
            return joblib.load(model_path)
        except:
            return self.train_model()

    def train_model(self):
        """Train ML models for different threat types"""
        # This is a placeholder - in production, this would load and train on actual data
        from sklearn.datasets import make_classification
        # Adjust parameters to ensure compatibility with scikit-learn's make_classification
        X, y = make_classification(n_samples=1000, n_features=20, n_classes=4, n_clusters_per_class=1, n_informative=5, random_state=42)
        model = RandomForestClassifier(n_estimators=100, random_state=42)
        model.fit(X, y)
        return model

    def analyze_text(self, text):
        """Analyze text content for specific threat types with hardcoded rules"""
        try:
            # Default values
            threat_type = 'safe'
            confidence = 0.9  # High confidence for safe by default
            analysis = 'No threats detected in text'
            
            # Check if text is empty or too short
            if not text or len(text.strip()) < 5:
                return {
                    'threat_type': 'safe',
                    'details': {
                        'confidence': 1.0,
                        'analysis': 'Empty or insufficient text for analysis'
                    }
                }
                
            # Convert to lowercase for case-insensitive matching
            text_lower = text.lower()
            
            # Hardcoded patterns for different threat types
            phishing_indicators = [
                'password', 'account', 'verify', 'login', 'bank', 'paypal', 'amazon',
                'urgent', 'immediately', 'suspended', 'limited', 'verify', 'confirm',
                'ssn', 'social security', 'credit card', 'password', 'username',
                'click here', 'verify now', 'account suspended', 'verify your account'
            ]
            
            spam_indicators = [
                'free', 'win', 'prize', 'congratulations', 'selected', 'winner',
                'exclusive', 'offer', 'limited time', 'act now', 'click here',
                'order now', 'special promotion', 'buy now', 'discount', 'save up to'
            ]
            
            # Check for phishing indicators
            phishing_matches = [ind for ind in phishing_indicators if ind in text_lower]
            if phishing_matches:
                threat_type = 'phishing'
                confidence = 0.95
                analysis = f'Phishing indicators found: {", ".join(phishing_matches[:3])}...'
            # Check for spam indicators
            elif any(ind in text_lower for ind in spam_indicators):
                threat_type = 'spam'
                confidence = 0.85
                analysis = 'Text contains common spam indicators'
            
            # Prepare response with detailed analysis
            response = {
                'threat_type': threat_type,
                'details': {
                    'confidence': round(confidence, 2),  # Round to 2 decimal places
                    'analysis': analysis,
                    'indicators_found': phishing_matches,
                    'input_type': 'text',
                    'input_content': text[:500]  # Return first 500 chars for reference
                }
            }
            
            # Add URL information if available
            url_pattern = r'https?://[^\s\n\r]+'
            urls = re.findall(url_pattern, text)
            if urls:
                response['details']['urls_found'] = len(urls)
                response['details']['urls'] = urls[:5]  # Include first 5 URLs
                
            return response
            
            # Check for trusted domains in the text
            from utils.domain_analyzer import DomainAnalyzer
            
            # Extract URLs from text first to check for trusted domains
            url_pattern = r'https?://[^\s\n\r]+'
            urls = re.findall(url_pattern, text)
            
            # Check if any URL is from a trusted domain
            for url in urls:
                try:
                    if DomainAnalyzer.is_trusted_domain(url):
                        is_trusted = True
                        break
                except Exception as e:
                    print(f"Error checking trusted domain {url}: {e}")
            
            # Check for common phishing/suspicious patterns
            suspicious_keywords = [
                'password', 'account', 'verify', 'login', 'bank', 'paypal', 'amazon',
                'urgent', 'immediately', 'suspended', 'limited', 'verify', 'confirm',
                'ssn', 'social security', 'credit card', 'password', 'username'
            ]
            
            # Check for suspicious patterns
            suspicious_count = sum(1 for word in suspicious_keywords if word in text.lower())
            has_urls = len(urls) > 0
            
            # Determine threat type based on analysis
            if is_trusted:
                threat_type = 'safe'
                confidence = 0.9
                analysis = 'Content from a trusted domain'
            elif has_urls and suspicious_count > 2:
                threat_type = 'phishing'
                confidence = 0.85
                analysis = 'Suspicious text with multiple URLs and potential phishing keywords'
            elif has_urls:
                threat_type = 'suspicious'
                confidence = 0.7
                analysis = 'Contains URLs - please verify before clicking'
            elif suspicious_count > 1:
                threat_type = 'suspicious'
                confidence = 0.6
                analysis = 'Contains multiple suspicious keywords'
            else:
                threat_type = 'safe'
                confidence = 0.9
                analysis = 'No obvious threats detected'
                
            return {
                'threat_type': threat_type,
                'details': {
                    'confidence': confidence,
                    'analysis': analysis,
                    'is_trusted_domain': is_trusted,
                    'suspicious_keywords_found': suspicious_count,
                    'urls_found': len(urls)
                }
            }
            
            # Only proceed with ML analysis if we have enough text
            if len(text.strip()) > 10:
                try:
                    # Vectorize text
                    text_vector = self.text_vectorizer.transform([text]).toarray()
                    
                    # Predict threat if we have a valid vector
                    if text_vector.size > 0:
                        try:
                            prediction = self.text_model.predict(text_vector)[0]
                            probabilities = self.text_model.predict_proba(text_vector)[0]
                            confidence = max(probabilities) if probabilities.size > 0 else 0.9
                        except Exception as predict_error:
                            print(f"Prediction warning: {predict_error}")
                            confidence = 0.7  # Medium confidence if prediction fails
                except Exception as e:
                    print(f"ML analysis warning: {e}")
            
            # Extract URLs from text if not already done
            if not urls:  # In case we didn't extract URLs earlier
                try:
                    urls = re.findall(url_pattern, text)
                except Exception as e:
                    print(f"URL parsing warning: {e}")
            
            # Analyze each URL
            for url in urls:
                try:
                    analysis = DomainAnalyzer.analyze_url_content(url)
                    url_analyses.append(analysis)
                except Exception as e:
                    print(f"URL analysis warning for {url}: {e}")
                    url_analyses.append({
                        'url': url,
                        'suspicious': True,
                        'reasons': ['URL analysis failed'],
                        'tags': ['error']
                    })
            
            # Extract features safely
            features = {
                'length': len(text),
                'uppercase': sum(1 for c in text if c.isupper()),
                'numbers': sum(1 for c in text if c.isdigit()),
                'special_chars': sum(1 for c in text if not c.isalnum()),
                'urls': urls,
                'url_analyses': [{'url': url, **analysis} for url, analysis in zip(urls, url_analyses)] if url_analyses else [],
                'email': [w for w in text.split() if '@' in w and '.' in w],
                'is_trusted_domain': is_trusted
            }
                
            # Try to get additional features if possible
            try:
                features.update({
                    'keywords': self.check_keywords(text) if hasattr(self, 'check_keywords') else [],
                    'language': self.detect_language(text) if hasattr(self, 'detect_language') else 'en',
                    'sentiment': self.analyze_sentiment(text) if hasattr(self, 'analyze_sentiment') else {'polarity': 0, 'subjectivity': 0},
                    'entities': self.extract_entities(text) if hasattr(self, 'extract_entities') else []
                })
            except Exception as e:
                print(f"Feature extraction warning: {e}")
                # Ensure we have all required features even if some extractions fail
                features.update({
                    'keywords': features.get('keywords', []),
                    'language': features.get('language', 'en'),
                    'sentiment': features.get('sentiment', {'polarity': 0, 'subjectivity': 0}),
                    'entities': features.get('entities', [])
                })
            
            # Determine specific threat type
            threat_type = self.determine_threat_type(text, features, url_analyses)
            
            # If we have a trusted domain, override to safe
            if is_trusted:
                threat_type = 'safe'
                confidence = max(confidence, 0.9)  # High confidence for trusted domains
            
            # Ensure confidence is a valid float between 0 and 1
            confidence = max(0.0, min(1.0, float(confidence) if confidence is not None else 0.5))
            
            # Prepare the result
            result = {
                'threat_type': threat_type or 'safe',  # Default to safe if None
                'details': {
                    'text_content': (text[:197] + '...') if text and len(text) > 200 else (text or ''),
                    'features': features,
                    'confidence': confidence,
                    'analysis': self.get_text_analysis(threat_type, features)
                }
            }
            
            # Add website tags if we have URL analyses
            if url_analyses:
                result['details']['website_tags'] = []
                for analysis in url_analyses:
                    if 'tags' in analysis:
                        result['details']['website_tags'].extend(analysis['tags'])
                
                # Remove duplicates while preserving order
                if 'website_tags' in result['details']:
                    seen = set()
                    result['details']['website_tags'] = [x for x in result['details']['website_tags'] 
                                                         if not (x in seen or seen.add(x))]
            
            return result
            
        except Exception as e:
            print(f"Error analyzing text: {e}")
            return {
                'threat_type': 'unknown',
                'details': {
                    'error': str(e),
                    'confidence': 0.0,
                    'analysis': 'Error occurred during analysis'
                }
            }

    def detect_language(self, text):
        """Detect text language"""
        try:
            from langdetect import detect
            return detect(text)
        except:
            return 'unknown'

    def analyze_sentiment(self, text):
        """Analyze text sentiment"""
        try:
            from textblob import TextBlob
            blob = TextBlob(text)
            return {
                'polarity': blob.sentiment.polarity,
                'subjectivity': blob.sentiment.subjectivity
            }
        except:
            return {'polarity': 0, 'subjectivity': 0}

    def extract_entities(self, text):
        """Extract named entities"""
        try:
            import spacy
            nlp = spacy.load('en_core_web_sm')
            doc = nlp(text)
            return [{'text': ent.text, 'label': ent.label_} for ent in doc.ents]
        except:
            return []

    def determine_threat_type(self, text, features, url_analyses):
        """Determine specific threat type based on content and URL analysis"""
        text_lower = text.lower()
        
        # If from a trusted domain, mark as safe
        if features.get('is_trusted_domain', False):
            return 'safe'
            
        # Check for specific threat indicators
        if any(analysis['suspicious'] for analysis in url_analyses):
            return 'suspicious_url'
            
        # Check for spam indicators
        spam_indicators = ['win', 'free', 'prize', 'congratulations', 'lottery', 'selected', 'winner', 'claim', 'offer']
        if any(word in text_lower for word in spam_indicators):
            return 'spam'
            
        # Check for phishing indicators
        phishing_indicators = ['login', 'password', 'account', 'verify', 'bank', 'paypal', 'amazon', 'urgent', 'required']
        if any(word in text_lower for word in phishing_indicators):
            return 'phishing'
            
        # Check for malware indicators
        malware_indicators = ['.exe', '.dll', '.bat', '.cmd', '.vbs', '.js', 'download', 'install', 'update']
        if any(ext in text_lower for ext in malware_indicators):
            return 'malware'
            
        # Check for clickbait
        clickbait_indicators = ["you won't believe", 'shocking', 'amazing', 'incredible', 'mind-blowing', 'doctors hate this']
        if any(phrase in text_lower for phrase in clickbait_indicators):
            return 'clickbait'
            
        # Check for prank/scam
        scam_indicators = ['nigerian prince', 'lottery winner', 'inheritance', 'urgent help', 'bank transfer']
        if any(phrase in text_lower for phrase in scam_indicators):
            return 'scam'
            
        # Check for clickjacking
        if any(tag in text_lower for tag in ['iframe', 'overlay', 'z-index', 'opacity']):
            return 'clickjacking'
            
        # Default to safe if no threats detected
        return 'safe'

    def get_text_analysis(self, threat_type, features):
        """Generate detailed analysis based on threat type"""
        analysis = {
            'safe': {
                'message': 'No threats detected',
                'confidence': 0.95
            },
            'suspicious_url': {
                'message': 'Suspicious URL detected',
                'reasons': [reason for analysis in features.get('url_analyses', []) 
                           for reason in analysis.get('reasons', [])],
                'tags': [tag for analysis in features.get('url_analyses', []) 
                        for tag in analysis.get('tags', [])]
            },
            'spam': {
                'message': 'Potential spam content detected',
                'indicators': ['Contains common spam keywords', 'Unusual number of special characters']
            },
            'phishing': {
                'message': 'Potential phishing attempt detected',
                'indicators': ['Contains sensitive information requests', 'Suspicious URLs']
            },
            'malware': {
                'message': 'Potential malware distribution detected',
                'indicators': ['Contains suspicious file extensions', 'Download prompts detected']
            },
            'clickbait': {
                'message': 'Potential clickbait content',
                'indicators': ['Sensational or exaggerated claims', 'Attention-grabbing language']
            },
            'scam': {
                'message': 'Potential scam detected',
                'indicators': ['Requests for money or personal information', 'Too good to be true offers']
            },
            'clickjacking': {
                'message': 'Potential clickjacking attempt',
                'indicators': ['Hidden elements detected', 'Suspicious iframe usage']
            }
        }
        
        # Add URL analysis if available
        if 'url_analyses' in features and features['url_analyses']:
            analysis['url_analysis'] = features['url_analyses']
            
        return analysis.get(threat_type, {
            'message': 'Unknown threat type',
            'confidence': 0.5
        })

    def find_phishing_patterns(self, features):
        """Find phishing-specific patterns"""
        patterns = []
        if features.get('keywords', {}).get('phishing'):
            patterns.extend(features['keywords']['phishing'])
        return patterns

    def analyze_suspicious_urls(self, url_count):
        """Analyze suspicious URLs"""
        return {
            'count': url_count,
            'suspicious': url_count > 2,
            'reason': 'Multiple URLs in text' if url_count > 2 else 'Single URL'
        }

    def analyze_suspicious_emails(self, email_count):
        """Analyze suspicious emails"""
        return {
            'count': email_count,
            'suspicious': email_count > 1,
            'reason': 'Multiple emails in text' if email_count > 1 else 'Single email'
        }

    def analyze_image(self, image_data):
        """Analyze image for malicious content"""
        try:
            # Convert base64 to image
            import base64
            from io import BytesIO
            
            # Remove base64 header if present
            if image_data.startswith('data:image/'): 
                image_data = image_data.split(',')[1]
            
            # Decode and create image
            image = Image.open(BytesIO(base64.b64decode(image_data)))
            
            # Extract text from image
            text = pytesseract.image_to_string(image)
            
            # Analyze extracted text
            text_analysis = self.analyze_text(text)
            
            # Check for suspicious patterns
            suspicious_patterns = self.check_image_patterns(image)
            
            # Check for QR codes
            try:
                import pyzbar.pyzbar as pyzbar
                decoded = pyzbar.decode(image)
                if decoded:
                    qr_data = decoded[0].data.decode('utf-8')
                    qr_analysis = self.analyze_qrcode(qr_data)
                    text_analysis['details']['qr_analysis'] = qr_analysis
            except:
                pass
            
            return {
                'threat_type': text_analysis['threat_type'],
                'details': {
                    'extracted_text': text,
                    'text_analysis': text_analysis['details'],
                    'image_patterns': suspicious_patterns,
                    'dimensions': f"{image.width}x{image.height}",
                    'format': image.format
                },
            }
        except Exception as e:
            return {
                'threat_type': 'unknown',
                'details': {
                    'error': str(e),
                    'confidence': 0.0
                }
            }

    def analyze_qrcode(self, qrcode_path):
        """Analyze QR code content for threats"""
        try:
            # Decode QR code
            from pyzbar.pyzbar import decode
            image = Image.open(qrcode_path)
            decoded = decode(image)
            
            if decoded:
                # Extract QR code data
                qr_data = decoded[0].data.decode('utf-8')
                
                # Analyze QR code content
                if qr_data.startswith(('http://', 'https://')):
                    # If it's a URL, analyze as URL
                    return self.analyze_url(qr_data)
                else:
                    # Analyze as text
                    return self.analyze_text(qr_data)
            
            return {
                'threat_type': 'unknown',
                'details': {
                    'error': 'No QR code data found',
                    'confidence': 0.0
                }
            }
        except Exception as e:
            return {
                'threat_type': 'unknown',
                'details': {
                    'error': str(e),
                    'confidence': 0.0
                }
            }

    def calculate_color_variance(self, image):
        """Calculate color variance in image"""
        if image.mode == 'RGB':
            pixels = np.array(image)
            return np.var(pixels)
        return 0

    def calculate_sharpness(self, image):
        """Calculate image sharpness"""
        if image.mode == 'RGB':
            pixels = np.array(image)
            laplacian = np.array([
                [0, -1, 0],
                [-1, 4, -1],
                [0, -1, 0]
            ])
            return np.sum(np.abs(np.convolve(pixels.flatten(), laplacian.flatten())))
        return 0

    def analyze_url(self, url):
        """Analyze URL for malicious content with optimized performance
        
        Returns:
            dict: Analysis result with threat type, confidence, and details
        """
        try:
            # Default values
            threat_type = 'safe'
            confidence = 0.9
            analysis = 'No threats detected in URL'
            indicators_found = []
            
            # Parse URL once
            parsed_url = urlparse(url.lower())
            domain = parsed_url.netloc
            path = parsed_url.path
            query = parsed_url.query or ''
            
            # Combine path and query for analysis
            url_components = f"{path}?{query}"
            
            # Check for URL shorteners first (using set for O(1) lookup)
            domain_parts = domain.split('.')
            if len(domain_parts) > 2 and domain in self.URL_SHORTENERS:
                threat_type = 'suspicious'
                confidence = 0.85
                analysis = 'URL contains a URL shortener which may hide the true destination'
                indicators_found.append('url_shortener')
                
                # Return early for shorteners to save processing
                return self._format_response(threat_type, confidence, analysis, indicators_found, domain, url)
                
            # Check for suspicious TLDs
            tld = f".{domain_parts[-1]}" if domain_parts else ''
            if tld in self.SUSPICIOUS_TLDS:
                threat_type = 'suspicious'
                confidence = 0.8
                analysis = f'Suspicious TLD detected: {tld}'
                indicators_found.append(f'suspicious_tld:{tld}')
            
            # Check for threat indicators
            for threat_type_name, indicators in self.THREAT_INDICATORS.items():
                matches = [ind for ind in indicators if ind in url_components]
                if matches:
                    threat_type = threat_type_name
                    indicators_found.extend(matches[:5])  # Limit to first 5 indicators
                    confidence = min(0.99, 0.7 + (len(matches) * 0.05))
                    analysis = f'URL contains {len(matches)} indicators of {threat_type} content.'
                    if indicators_found:
                        analysis += f' Indicators: {", ".join(indicators_found[:3])}...'
                    break  # Stop at first match (priority order)
            
            # If no specific threats found, check domain reputation
            if threat_type == 'safe':
                try:
                    from utils.domain_analyzer import DomainAnalyzer
                    if DomainAnalyzer.is_trusted_domain(domain):
                        threat_type = 'safe'
                        confidence = 0.9
                        analysis = 'Domain is in the trusted list'
                    else:
                        # Check for suspicious domain patterns
                        suspicious_patterns = [
                            r'\d{8,}',  # Long numbers
                            r'[a-z]\d{3,}',  # Letters followed by multiple digits
                            r'[\w-]+\.(xyz|tk|ml|ga|cf|gq|pw|cc|top|club|site|online|store|webcam|party|gdn|link|bid|win|vip|work|tech|space|press|website|host|xyz|site|online|store|tech|space|press|website|host)'
                        ]
                        
                        if any(re.search(pattern, domain) for pattern in suspicious_patterns):
                            threat_type = 'suspicious'
                            confidence = 0.75
                            analysis = 'Suspicious domain pattern detected'
                            indicators_found.append('suspicious_domain_pattern')
                except Exception as e:
                    print(f"Error checking domain reputation: {e}")
            
            # Prepare response with detailed analysis
            response = {
                'threat_type': threat_type,
                'details': {
                    'confidence': round(confidence, 2),
                    'analysis': analysis,
                    'indicators_found': indicators_found,
                    'domain': domain,
                    'url': url[:500]  # Return first 500 chars for reference
                }
            }
            
            # Add additional metadata if available
            if threat_type != 'safe':
                response['details']['recommendation'] = 'Proceed with caution. Do not enter sensitive information.'
            
            return response
            
            # Check if domain is in safe list
            is_trusted = any(domain == safe or domain.endswith('.' + safe) for safe in safe_domains)
            
            # Check for suspicious patterns
            is_shortened = any(short in domain for short in url_shorteners)
            has_suspicious_tld = any(domain.endswith(tld) for tld in suspicious_tlds)
            has_ip = bool(re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain))
            has_at_symbol = '@' in domain
            
            # Check for specific threat indicators in URL
            has_phishing = any(ind in url_lower for ind in phishing_indicators)
            has_spam = any(ind in url_lower for ind in spam_indicators)
            has_prank = any(ind in url_lower for ind in prank_indicators)
            has_clickbait = any(ind in url_lower for ind in clickbait_indicators)
            
            # Determine threat type and confidence
            threat_type = 'safe'
            confidence = 0.9  # Default confidence for safe
            analysis = 'No obvious threats detected'
            
            if is_trusted:
                threat_type = 'safe'
                confidence = 0.95
                analysis = 'URL is from a trusted domain'
            elif has_phishing:
                threat_type = 'phishing'
                confidence = 0.9
                analysis = 'URL contains common phishing indicators'
            elif has_spam:
                threat_type = 'spam'
                confidence = 0.85
                analysis = 'URL contains common spam indicators'
            elif has_prank:
                threat_type = 'prank'
                confidence = 0.8
                analysis = 'URL appears to be a prank or joke'
            elif has_clickbait:
                threat_type = 'clickbait'
                confidence = 0.8
                analysis = 'URL appears to be clickbait'
            elif is_shortened or has_suspicious_tld or has_ip or has_at_symbol:
                threat_type = 'suspicious'
                confidence = 0.75
                analysis = 'URL has suspicious characteristics'
            
            # Check for clickjacking indicators in the page content if possible
            try:
                if any(ind in url_lower for ind in clickjacking_indicators):
                    threat_type = 'clickjacking'
                    confidence = 0.9
                    analysis = 'URL may be used for clickjacking attacks'
            except:
                pass  # Skip if we can't check the page content
            
            return {
                'threat_type': threat_type,
                'details': {
                    'confidence': confidence,
                    'analysis': analysis,
                    'domain': domain,
                    'is_trusted': is_trusted,
                    'is_shortened': is_shortened,
                    'has_suspicious_tld': has_suspicious_tld,
                    'has_ip': has_ip,
                    'has_at_symbol': has_at_symbol,
                    'input_type': 'url',
                    'input_content': url
                }
            }
            
        except Exception as e:
            return {
                'threat_type': 'error',
                'details': {
                    'error': str(e),
                    'confidence': 0.0,
                    'analysis': 'Error occurred during URL analysis',
                    'input_type': 'url',
                    'input_content': url
                }
            }
    def analyze_file(self, file_path):
        """Analyze file for malicious content"""
        try:
            # Get file type
            import magic
            file_type = magic.from_file(file_path, mime=True)
            
            # Extract file features
            features = self.extract_file_features(file_path)
            
            # Get file content based on type
            content = self.get_file_content(file_type, file_path)
            
            # Analyze file content based on type
            analysis = {}
            if file_type == 'text/plain':
                analysis = self.analyze_text(content)
            elif file_type.startswith('image/'):  # image/jpeg, image/png, etc.
                analysis = self.analyze_image(file_path)
            elif file_type == 'application/pdf':
                analysis = self.analyze_pdf(file_path)
            elif file_type == 'application/zip':
                analysis = self.analyze_archive(file_path)
            
            return {
                'threat_type': analysis.get('threat_type', 'unknown'),
                'details': {
                    'file_type': file_type,
                    'file_size': os.path.getsize(file_path),
                    'file_features': features,
                    'file_content': content[:1000] + '...' if len(content) > 1000 else content,
                    'analysis': analysis
                }
            }
        except Exception as e:
            return {'error': str(e)}

    def get_file_content(self, file_type, file_path):
        """Get file content based on type"""
        try:
            if file_type == 'text/plain':
                with open(file_path, 'r', encoding='utf-8') as f:
                    return f.read()
            elif file_type.startswith('image/'):
                return f'Image file: {file_type}'
            elif file_type == 'application/pdf':
                import PyPDF2
                with open(file_path, 'rb') as f:
                    pdf = PyPDF2.PdfReader(f)
                    return ' '.join([page.extract_text() for page in pdf.pages])
            elif file_type == 'application/zip':
                import zipfile
                with zipfile.ZipFile(file_path, 'r') as zipf:
                    return ', '.join(zipf.namelist())
            else:
                return f'Unknown file type: {file_type}'
        except:
            return f'Could not read file content for type: {file_type}'

    def analyze_pdf(self, file_path):
        """Analyze PDF files"""
        try:
            import PyPDF2
            with open(file_path, 'rb') as f:
                pdf = PyPDF2.PdfReader(f)
                text = ' '.join([page.extract_text() for page in pdf.pages])
                return self.analyze_text(text)
        except:
            return {'error': 'Could not analyze PDF'}

    def analyze_archive(self, file_path):
        """Analyze archive files"""
        try:
            import zipfile
            with zipfile.ZipFile(file_path, 'r') as zipf:
                files = zipf.namelist()
                suspicious = [f for f in files if f.endswith(('.exe', '.dll', '.bat', '.js'))]
                return {
                    'threat_type': 'archive',
                    'details': {
                        'files': files,
                        'suspicious_files': suspicious,
                        'count': len(files),
                        'suspicious_count': len(suspicious)
                    }
                }
        except Exception as e:
            return {'error': str(e)}
        except:
            return {'error': 'Could not analyze archive'}

    def analyze_qrcode(self, qrcode_path):
        """Analyze QR code content"""
        try:
            # Decode QR code
            qr = qrcode.QRCode()
            qr_data = qr.decode(qrcode_path)
            
            # Analyze decoded content
            if qr_data.startswith('http'):
                return self.analyze_url(qr_data)
            else:
                return self.analyze_text(qr_data)
        except Exception as e:
            return {'error': str(e)}

    def contains_ip(self, url):
        """Check if URL contains an IP address"""
        try:
            # Regular expression to match IPv4 addresses
            ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
            
            # Extract domain from URL
            parsed = urlparse(url)
            domain = parsed.netloc or parsed.path.split('/')[0]
            
            # Check if domain is an IP address
            if re.match(ip_pattern, domain):
                return True
                
            return False
        except Exception as e:
            print(f"Error checking for IP in URL {url}: {e}")
            return False
            
    def extract_url_features(self, url):
        """Extract features from URL"""
        features = {
            'length': len(url),
            'subdomains': url.count('.') - 1,
            'path_length': len(urlparse(url).path),
            'query_params': len(urlparse(url).query.split('&')),
            'special_chars': sum(1 for c in url if c in ['-', '_', '?', '=', '&']),
            'ip_address': self.contains_ip(url),
            'short_url': len(url) < 30
        }
        return features

    def extract_file_features(self, file_path):
        """Extract features from file"""
        features = {
            'entropy': self.calculate_entropy(file_path),
            'extension': os.path.splitext(file_path)[1].lower(),
            'magic_number': self.get_magic_number(file_path),
            'file_size': os.path.getsize(file_path)
        }
        return features

    def check_keywords(self, text):
        """Check for suspicious keywords"""
        keywords = {
            'phishing': ['login', 'verify', 'password', 'account', 'secure'],
            'malware': ['download', 'executable', 'installer', '.exe', '.dll'],
            'clickbait': ['shocking', 'unbelievable', 'you won', 'must see'],
            'ransomware': ['encrypt', 'decrypt', 'payment', 'bitcoin'],
            'clickjacking': ['iframe', 'click here', 'hidden', 'overlay'],
            'malicious': ['exploit', 'vulnerability', 'attack', 'hack']
        }
        
        found_keywords = {}
        for threat_type, words in keywords.items():
            found_keywords[threat_type] = [w for w in words if w in text.lower()]
        
        return found_keywords

    def check_image_patterns(self, image_path):
        """Check for suspicious patterns in images"""
        try:
            img = Image.open(image_path)
            pixels = np.array(img)
            
            patterns = {
                'hidden_text': self.detect_hidden_text(pixels),
                'watermark': self.detect_watermark(pixels),
                'suspicious_colors': self.detect_suspicious_colors(pixels)
            }
            
            return patterns
        except:
            return {}

    def analyze_website_content(self, url):
        """Analyze website content"""
        try:
            # Perform comprehensive analysis
            analysis = {}
            
            # Basic website content
            response = requests.get(url)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Extract permissions
            permissions = self.extract_website_permissions(soup)
            
            # Check for suspicious content
            suspicious_content = self.check_suspicious_content(soup)
            
            # Get domain information
            domain_info = self.get_domain_info(url)
            
            # Perform Google search for reputation
            search_results = self.get_google_search_results(url)
            
            # Check for similar malicious sites
            related_malicious = self.find_related_malicious_sites(url)
            
            # Get DNS records
            dns_records = self.get_dns_records(url)
            
            # Get server information
            server_info = self.get_server_info(url)
            
            # Get content analysis
            content_analysis = self.analyze_content(soup)
            
            return {
                'permissions': permissions,
                'suspicious_content': suspicious_content,
                'domain_info': domain_info,
                'google_search': search_results,
                'related_malicious': related_malicious,
                'dns_records': dns_records,
                'server_info': server_info,
                'content_analysis': content_analysis,
                'content_type': response.headers.get('Content-Type', 'unknown')
            }
        except Exception as e:
            return {'error': str(e)}

    def get_domain_info(self, url):
        """Get detailed domain information"""
        try:
            parsed_url = urlparse(url)
            domain = parsed_url.netloc
            
            # Whois lookup
            whois_info = whois.whois(domain)
            
            # Domain age calculation
            creation_date = whois_info.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            domain_age = (datetime.now() - creation_date).days if creation_date else None
            
            return {
                'domain': domain,
                'creation_date': str(creation_date) if creation_date else None,
                'domain_age': domain_age,
                'registrar': whois_info.registrar,
                'status': whois_info.status,
                'expiration_date': str(whois_info.expiration_date) if whois_info.expiration_date else None
            }
        except:
            return {'error': 'Unable to get domain information'}

    def get_google_search_results(self, url):
        """Get Google search results for reputation"""
        try:
            # Search for reputation
            search_query = f'site:{url} reputation safety scam phishing malware'
            results = googlesearch.search(search_query, num_results=10)
            
            # Analyze search results
            reputation = {
                'positive': 0,
                'negative': 0,
                'neutral': 0,
                'total': len(results)
            }
            
            for result in results:
                if 'scam' in result.lower() or 'malware' in result.lower():
                    reputation['negative'] += 1
                elif 'safe' in result.lower() or 'trusted' in result.lower():
                    reputation['positive'] += 1
                else:
                    reputation['neutral'] += 1
            
            return {
                'results': results,
                'reputation': reputation
            }
        except:
            return {'error': 'Unable to perform Google search'}

    def find_related_malicious_sites(self, url):
        """Find related malicious sites"""
        try:
            # Extract domain
            parsed_url = urlparse(url)
            domain = parsed_url.netloc
            
            # Search for related malicious sites
            search_query = f'sites like {domain} malware scam phishing'
            results = googlesearch.search(search_query, num_results=5)
            
            return {
                'related_sites': results,
                'count': len(results)
            }
        except:
            return {'error': 'Unable to find related sites'}

    def get_dns_records(self, url):
        """Get DNS records"""
        try:
            parsed_url = urlparse(url)
            domain = parsed_url.netloc
            
            # Get DNS records
            records = {}
            
            # A records
            try:
                a_records = dns.resolver.resolve(domain, 'A')
                records['A'] = [str(r) for r in a_records]
            except:
                records['A'] = []
            
            # MX records
            try:
                mx_records = dns.resolver.resolve(domain, 'MX')
                records['MX'] = [str(r) for r in mx_records]
            except:
                records['MX'] = []
            
            # NS records
            try:
                ns_records = dns.resolver.resolve(domain, 'NS')
                records['NS'] = [str(r) for r in ns_records]
            except:
                records['NS'] = []
            
            return records
        except:
            return {'error': 'Unable to get DNS records'}

    def get_server_info(self, url):
        """Get server information"""
        try:
            response = requests.get(url)
            
            return {
                'server': response.headers.get('Server', 'Unknown'),
                'content_type': response.headers.get('Content-Type', 'Unknown'),
                'encoding': response.headers.get('Content-Encoding', 'Unknown'),
                'language': response.headers.get('Content-Language', 'Unknown'),
                'length': len(response.content)
            }
        except:
            return {'error': 'Unable to get server information'}

    def analyze_content(self, soup):
        """Analyze website content"""
        try:
            # Extract text content
            text = soup.get_text()
            
            # Analyze content
            content_analysis = {
                'word_count': len(text.split()),
                'image_count': len(soup.find_all('img')),
                'link_count': len(soup.find_all('a')),
                'iframe_count': len(soup.find_all('iframe')),
                'script_count': len(soup.find_all('script')),
                'permissions': self.extract_permissions(soup),
                'suspicious_patterns': self.find_suspicious_patterns(text)
            }
            
            return content_analysis
        except:
            return {'error': 'Unable to analyze content'}

    def extract_permissions(self, soup):
        """Extract permissions requested by website"""
        try:
            permissions = {
                'camera': False,
                'storage': False,
                'location': False,
                'microphone': False,
                'notifications': False
            }
            
            # Check for permission requests
            scripts = soup.find_all('script')
            for script in scripts:
                script_text = str(script)
                if 'camera' in script_text.lower():
                    permissions['camera'] = True
                if 'storage' in script_text.lower():
                    permissions['storage'] = True
                if 'location' in script_text.lower():
                    permissions['location'] = True
                if 'microphone' in script_text.lower():
                    permissions['microphone'] = True
                if 'notification' in script_text.lower():
                    permissions['notifications'] = True
            
            return permissions
        except:
            return {'error': 'Unable to extract permissions'}

    def find_suspicious_patterns(self, text):
        """Find suspicious patterns in content"""
        try:
            patterns = {
                'phishing': False,
                'malware': False,
                'clickbait': False,
                'suspicious_links': []
            }
            
            # Check for phishing patterns
            phishing_patterns = ['verify', 'login', 'password', 'secure', 'bank', 'account']
            if any(pattern in text.lower() for pattern in phishing_patterns):
                patterns['phishing'] = True
            
            # Check for malware patterns
            malware_patterns = ['download', 'installer', 'exe', 'dll', 'apk']
            if any(pattern in text.lower() for pattern in malware_patterns):
                patterns['malware'] = True
            
            # Check for clickbait patterns
            clickbait_patterns = ['shocking', 'unbelievable', 'must see', 'amazing']
            if any(pattern in text.lower() for pattern in clickbait_patterns):
                patterns['clickbait'] = True
            
            # Find suspicious links
            url_pattern = r'https?://[\w.-]+(?:/[\w.-]*)*\/?'
            links = re.findall(url_pattern, text)
            for link in links:
                if any(bad_word in link.lower() for bad_word in ['malware', 'scam', 'phishing']):
                    patterns['suspicious_links'].append(link)
            
            return patterns
        except:
            return {'error': 'Unable to find suspicious patterns'}

    def extract_website_permissions(self, soup):
        """Extract website permissions"""
        permissions = {
            'camera': False,
            'storage': False,
            'location': False,
            'microphone': False
        }
        
        # Check for permission requests
        scripts = soup.find_all('script')
        for script in scripts:
            if 'camera' in str(script).lower():
                permissions['camera'] = True
            if 'storage' in str(script).lower():
                permissions['storage'] = True
            if 'location' in str(script).lower():
                permissions['location'] = True
            if 'microphone' in str(script).lower():
                permissions['microphone'] = True
        
        return permissions

    def check_suspicious_content(self, soup):
        """Check for suspicious content in website"""
        suspicious_elements = {
            'iframe': False,
            'popup': False,
            'redirect': False,
            'javascript': False
        }
        
        # Check for suspicious elements
        iframes = soup.find_all('iframe')
        if len(iframes) > 0:
            suspicious_elements['iframe'] = True
            
        popups = soup.find_all('div', {'class': 'popup'})
        if len(popups) > 0:
            suspicious_elements['popup'] = True
            
        scripts = soup.find_all('script')
        if any('window.location' in str(script) for script in scripts):
            suspicious_elements['redirect'] = True
            
        return suspicious_elements
