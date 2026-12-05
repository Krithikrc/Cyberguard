"""
Safe Threat Analyzer

This module implements a safe-by-default threat analyzer that only flags
content matching explicitly defined unsafe patterns. All other content is considered safe.
"""

from urllib.parse import urlparse, parse_qs
from typing import Dict, Any, List, Optional, Set, Pattern
import re

# Unsafe domains and patterns (manually added by the user)
UNSAFE_DOMAINS: Set[str] = set()
UNSAFE_URL_PATTERNS: Dict[str, List[Pattern]] = {}
UNSAFE_TEXT_PATTERNS: Dict[str, List[Pattern]] = {}

class SafeThreatAnalyzer:
    """A safe-by-default threat analyzer that only flags explicitly defined unsafe content.
    
    All content is considered safe unless it matches patterns in UNSAFE_DOMAINS,
    UNSAFE_URL_PATTERNS, or UNSAFE_TEXT_PATTERNS.
    """
    
    def __init__(self):
        """Initialize the safe threat analyzer."""
        # No patterns to compile by default - all content is safe unless explicitly marked unsafe
        pass
        
    @classmethod
    def add_unsafe_domain(cls, domain: str) -> None:
        """Add a domain to the list of unsafe domains.
        
        Args:
            domain: The domain to mark as unsafe (e.g., 'example.com')
        """
        if domain and isinstance(domain, str):
            domain = domain.lower().lstrip('www.')
            UNSAFE_DOMAINS.add(domain)
    
    @classmethod
    def add_unsafe_url_pattern(cls, pattern: str, pattern_type: str = 'custom') -> None:
        """Add a URL pattern to the list of unsafe patterns.
        
        Args:
            pattern: The regex pattern to match against URLs
            pattern_type: The type of threat (e.g., 'phishing', 'malware', 'scam')
        """
        if pattern and isinstance(pattern, str):
            if pattern_type not in UNSAFE_URL_PATTERNS:
                UNSAFE_URL_PATTERNS[pattern_type] = []
            compiled = re.compile(pattern, re.IGNORECASE)
            UNSAFE_URL_PATTERNS[pattern_type].append(compiled)
    
    @classmethod
    def add_unsafe_text_pattern(cls, pattern: str, pattern_type: str = 'custom') -> None:
        """Add a text pattern to the list of unsafe patterns.
        
        Args:
            pattern: The regex pattern to match against text content
            pattern_type: The type of threat (e.g., 'phishing', 'scam')
        """
        if pattern and isinstance(pattern, str):
            if pattern_type not in UNSAFE_TEXT_PATTERNS:
                UNSAFE_TEXT_PATTERNS[pattern_type] = []
            compiled = re.compile(pattern, re.IGNORECASE)
            UNSAFE_TEXT_PATTERNS[pattern_type].append(compiled)
    
    def is_unsafe_domain(self, domain: str) -> bool:
        """Check if a domain is in the unsafe list.
        
        Args:
            domain: The domain to check
            
        Returns:
            bool: True if the domain is in the unsafe list
        """
        if not domain:
            return False
            
        # Remove www. prefix if present
        domain = domain.lower().lstrip('www.')
        
        # Check exact match
        if domain in UNSAFE_DOMAINS:
            return True
            
        # Check subdomains (e.g., sub.evildomain.com matches evildomain.com)
        parts = domain.split('.')
        for i in range(len(parts) - 1):
            if '.'.join(parts[i:]) in UNSAFE_DOMAINS:
                return True
                
        return False
    
    def is_suspicious_url(self, url: str) -> Dict[str, Any]:
        """Check if a URL matches any unsafe patterns.
        
        Args:
            url: The URL to check
            
        Returns:
            dict: Threat information if matches unsafe patterns, else {'is_threat': False}
        """
        if not url:
            return {'is_threat': False}
            
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        
        # Check if domain is in unsafe list
        if self.is_unsafe_domain(domain):
            return {
                'is_threat': True,
                'threat_type': 'unsafe_domain',
                'confidence': 0.95,
                'reason': f'Domain is marked as unsafe: {domain}'
            }
        
        # Check URL against unsafe patterns
        for threat_type, patterns in UNSAFE_URL_PATTERNS.items():
            for pattern in patterns:
                if pattern.search(url):
                    return {
                        'is_threat': True,
                        'threat_type': threat_type,
                        'confidence': 0.95,
                        'reason': f'URL matches unsafe {threat_type} pattern: {pattern.pattern}'
                    }
        
        return {'is_threat': False}
    
    def analyze_text_content(self, text: str) -> Dict[str, Any]:
        """Analyze text content for unsafe patterns.
        
        Args:
            text: The text to analyze
            
        Returns:
            dict: Threat information if matches unsafe patterns, else {'is_threat': False}
        """
        if not text:
            return {'is_threat': False}
            
        text_lower = text.lower()
        
        # Check text against unsafe patterns
        for threat_type, patterns in UNSAFE_TEXT_PATTERNS.items():
            for pattern in patterns:
                if pattern.search(text_lower):
                    return {
                        'is_threat': True,
                        'threat_type': threat_type,
                        'confidence': 0.9,
                        'reason': f'Text matches unsafe {threat_type} pattern: "{pattern.pattern}"'
                    }
        
        return {'is_threat': False}
    
    def analyze_url(self, url: str) -> Dict[str, Any]:
        """Analyze a URL for potential threats.
        
        By default, all URLs are considered safe unless they match known unsafe patterns.
        
        Args:
            url: The URL to analyze
            
        Returns:
            dict: Analysis results with threat information
        """
        if not url or not url.strip():
            return {
                'threat_type': 'invalid',
                'details': {
                    'analysis': 'Empty URL provided',
                    'confidence': 1.0,
                    'reasons': ['No URL provided for analysis'],
                    'recommendation': 'Please provide a valid URL for analysis'
                }
            }
            
        try:
            # Parse URL
            parsed_url = urlparse(url)
            domain = parsed_url.netloc
            
            # Check against unsafe patterns
            threat_info = self.is_suspicious_url(url)
            
            if threat_info.get('is_threat'):
                # URL matches unsafe pattern
                return {
                    'threat_type': threat_info['threat_type'],
                    'details': {
                        'confidence': threat_info['confidence'],
                        'analysis': f'Unsafe URL detected: {threat_info["reason"]}',
                        'reasons': [threat_info['reason']],
                        'url_info': {
                            'domain': domain,
                            'path': parsed_url.path,
                            'query': parsed_url.query,
                            'scheme': parsed_url.scheme,
                            'full_url': url
                        },
                        'recommendation': 'This URL matches known unsafe patterns. Proceed with caution.',
                        'extracted_data': {
                            'domain': domain,
                            'path': parsed_url.path,
                            'query_params': parse_qs(parsed_url.query) if parsed_url.query else {},
                            'fragment': parsed_url.fragment
                        }
                    }
                }
            
            # Default: URL is considered safe
            return {
                'threat_type': 'safe',
                'details': {
                    'confidence': 0.99,
                    'analysis': 'No unsafe patterns detected in URL',
                    'reasons': ['URL does not match any known unsafe patterns'],
                    'url_info': {
                        'domain': domain,
                        'path': parsed_url.path,
                        'query': parsed_url.query,
                        'scheme': parsed_url.scheme,
                        'full_url': url
                    },
                    'recommendation': 'This URL appears to be safe',
                    'extracted_data': {
                        'domain': domain,
                        'path': parsed_url.path,
                        'query_params': parse_qs(parsed_url.query) if parsed_url.query else {},
                        'fragment': parsed_url.fragment
                    }
                }
            }
            
        except Exception as e:
            return {
                'threat_type': 'error',
                'details': {
                    'analysis': f'Error analyzing URL: {str(e)}',
                    'reasons': [f'Error during analysis: {str(e)}'],
                    'recommendation': 'Unable to complete analysis due to an error',
                    'error': str(e)
                }
            }
    
    def analyze_text(self, text: str) -> Dict[str, Any]:
        """Analyze text content for potential threats.
        
        By default, all text is considered safe unless it matches known unsafe patterns.
        
        Args:
            text: The text to analyze
            
        Returns:
            dict: Analysis results with threat information
        """
        if not text or not text.strip():
            return {
                'threat_type': 'invalid',
                'details': {
                    'analysis': 'Empty text provided',
                    'confidence': 1.0,
                    'reasons': ['No text provided for analysis'],
                    'recommendation': 'Please provide text to analyze'
                }
            }
            
        try:
            # Check text against unsafe patterns
            threat_info = self.analyze_text_content(text)
            
            if threat_info.get('is_threat'):
                # Text matches unsafe pattern
                return {
                    'threat_type': threat_info['threat_type'],
                    'details': {
                        'confidence': threat_info['confidence'],
                        'analysis': f'Unsafe content detected: {threat_info["reason"]}',
                        'reasons': [threat_info['reason']],
                        'recommendation': 'This text matches known unsafe patterns. Proceed with caution.',
                        'extracted_data': {
                            'text_length': len(text),
                            'word_count': len(text.split()),
                            'first_100_chars': text[:100] + ('...' if len(text) > 100 else '')
                        }
                    }
                }
            
            # Default: Text is considered safe
            return {
                'threat_type': 'safe',
                'details': {
                    'confidence': 0.99,
                    'analysis': 'No unsafe patterns detected in text',
                    'reasons': ['Text does not match any known unsafe patterns'],
                    'recommendation': 'This text appears to be safe',
                    'extracted_data': {
                        'text_length': len(text),
                        'word_count': len(text.split()),
                        'first_100_chars': text[:100] + ('...' if len(text) > 100 else '')
                    }
                }
            }
            
        except Exception as e:
            return {
                'threat_type': 'error',
                'details': {
                    'analysis': f'Error analyzing text: {str(e)}',
                    'reasons': [f'Error during analysis: {str(e)}'],
                    'recommendation': 'Unable to complete analysis due to an error',
                    'error': str(e)
                }
            }
