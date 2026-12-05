from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer
from sklearn.pipeline import Pipeline
from urllib.parse import urlparse
import joblib
import os
import re
import numpy as np
from typing import List, Dict, Any

# Create models directory if it doesn't exist
os.makedirs('models', exist_ok=True)

def extract_url_features(urls: List[str]) -> List[Dict[str, Any]]:
    """Extract features from URLs
    
    Args:
        urls: List of URLs to extract features from
        
    Returns:
        List of feature dictionaries for each URL
    """
    features = []
    for url in urls:
        try:
            parsed = urlparse(url)
            path = parsed.path.lower()
            netloc = parsed.netloc.lower()
            
            # Basic features
            url_features = {
                'has_https': int(parsed.scheme == 'https'),
                'url_length': len(url),
                'num_dots': url.count('.'),
                'num_hyphens': url.count('-'),
                'num_underscore': url.count('_'),
                'num_forward_slash': url.count('/'),
                'num_question_mark': url.count('?'),
                'num_equal': url.count('='),
                'num_at': url.count('@'),
                'has_ip': 1 if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', netloc) else 0,
                'has_port': 1 if ':' in netloc else 0,
                'has_query': 1 if parsed.query else 0,
                'has_anchor': 1 if parsed.fragment else 0,
                'path_length': len(path),
                'hostname_length': len(netloc),
                'is_shortened': 1 if any(d in netloc for d in ['bit.ly', 'goo.gl', 'tinyurl.com', 't.co']) else 0,
                'suspicious_tld': 1 if any(netloc.endswith(tld) for tld in ['.xyz', '.top', '.gq', '.ml', '.tk', '.cf']) else 0,
                'has_login': 1 if 'login' in path or 'signin' in path else 0,
                'has_secure': 1 if 'secure' in path or 'security' in path else 0,
            }
            features.append(url_features)
            
        except Exception as e:
            print(f"Error extracting features from URL '{url}': {e}")
            # If URL parsing fails, use default values
            features.append({
                'has_https': 0,
                'url_length': len(url) if url else 0,
                'num_dots': 0,
                'num_hyphens': 0,
                'num_underscore': 0,
                'num_forward_slash': 0,
                'num_question_mark': 0,
                'num_equal': 0,
                'num_at': 0,
                'has_ip': 0,
                'has_port': 0,
                'has_query': 0,
                'has_anchor': 0,
                'path_length': 0,
                'hostname_length': 0,
                'is_shortened': 0,
                'suspicious_tld': 0,
                'has_login': 0,
                'has_secure': 0,
            })
    
    return features

def create_url_model():
    """Create and return a URL classification model pipeline"""
    return Pipeline([
        ('vectorizer', DictVectorizer()),
        ('classifier', RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1))
    ])

def create_text_model():
    """Create and return a text classification model pipeline"""
    from sklearn.feature_extraction.text import TfidfVectorizer
    return Pipeline([
        ('vectorizer', TfidfVectorizer(max_features=1000, stop_words='english')),
        ('classifier', RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1))
    ])

def train_and_save_model(model_path: str, model_type: str) -> None:
    """Train and save ML model for different types
    
    Args:
        model_path: Path to save the trained model
        model_type: Type of model to train ('text' or 'url')
    """
    print(f"Training {model_type} model...")
    
    try:
        if model_type == 'text':
            # Sample text data
            texts = [
                "Win a free iPhone! Click here!",  # phishing
                "Your account has been compromised!",  # phishing
                "Please verify your account details",  # phishing
                "Check out our new products!",  # safe
                "Welcome to our website!",  # safe
                "Learn more about our services",  # safe
                # Add more training examples
                "Claim your prize now!",  # phishing
                "Your subscription is about to expire",  # phishing
                "Thanks for signing up!",  # safe
                "Your order has been confirmed"  # safe
            ]
            y = np.array([1, 1, 1, 0, 0, 0, 1, 1, 0, 0])  # 1 = threat, 0 = safe
            
            # Create and train text classifier
            model = create_text_model()
            model.fit(texts, y)
            
        elif model_type == 'url':
            # Sample URL data
            urls = [
                "https://www.google.com",  # safe
                "https://www.youtube.com",  # safe
                "https://www.gmail.com",  # safe
                "http://login.example.com",  # phishing
                "https://secure-payment.com/update",  # phishing
                "https://www.bank.com.verify",  # phishing
                # Add more training examples
                "https://www.facebook.com",  # safe
                "https://www.instagram.com",  # safe
                "http://account-update.newexample.com",  # phishing
                "https://verify-payment.secure.com"  # phishing
            ]
            y = np.array([0, 0, 0, 1, 1, 1, 0, 0, 1, 1])  # 1 = threat, 0 = safe
            
            # Extract features
            X = extract_url_features(urls)
            
            # Create and train URL classifier
            model = create_url_model()
            model.fit(X, y)
            
            # Save the feature extractor for URL models
            feature_extractor = {
                'extract_url_features': extract_url_features
            }
            feature_extractor_path = os.path.join(os.path.dirname(model_path), 'url_feature_extractor.pkl')
            joblib.dump(feature_extractor, feature_extractor_path)
            print(f"URL feature extractor saved to {feature_extractor_path}")
        else:
            raise ValueError(f"Unknown model type: {model_type}")
        
        # Save the trained model
        os.makedirs(os.path.dirname(model_path), exist_ok=True)
        joblib.dump(model, model_path)
        print(f"{model_type.capitalize()} model saved to {model_path}")
        
    except Exception as e:
        print(f"Error training {model_type} model: {e}")
        raise

if __name__ == "__main__":
    # Create models directory if it doesn't exist
    os.makedirs('models', exist_ok=True)
    
    # Train and save models
    train_and_save_model('models/text_classifier.pkl', 'text')
    train_and_save_model('models/url_classifier.pkl', 'url')
    
    print("\nModel training completed successfully!")

print("All models trained and saved successfully!")
