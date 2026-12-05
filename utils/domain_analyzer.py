import re
from urllib.parse import urlparse

class DomainAnalyzer:
    """Utility class for analyzing domains and URLs"""
    
    # Trusted top-level domains
    TRUSTED_TLDS = {'edu', 'gov', 'org', 'ac.in', 'nic.in', 'co.in', 'com', 'net', 'org', 'io', 'ai'}
    
    # Trusted organizations and services
    TRUSTED_ORGS = {
        # Educational and Research
        'iit', 'iim', 'iisc', 'tiss', 'tifr', 'isro', 'drdo', 'cdac', 'nasa', 'mit', 
        'harvard', 'stanford', 'ox', 'cam', 'princeton', 'yale', 'caltech', 'berkeley',
        
        # Google Services
        'google', 'gmail', 'youtube', 'drive', 'docs', 'sheets', 'slides', 'calendar', 
        'photos', 'meet', 'classroom', 'sites', 'keep', 'maps', 'play', 'chrome', 'android',
        'blogger', 'blogspot', 'firebase', 'cloud', 'gstatic', 'doubleclick', 'adservices',
        
        # Microsoft
        'microsoft', 'office', 'outlook', 'onedrive', 'live', 'skype', 'teams', 'azure',
        'windows', 'xbox', 'linkedin', 'github', 'npmjs', 'nuget',
        
        # E-commerce
        'amazon', 'flipkart', 'myntra', 'ajio', 'nykaa', 'meesho', 'snapdeal', 'shopclues',
        'tatacliq', 'bigbasket', 'grofers', 'dmart', 'reliance', 'jiomart', 'jiocinema',
        'jioplay', 'jio', 'reliance', 'airtel', 'airteldigital', 'airtelxstream',
        
        # Social Media
        'facebook', 'instagram', 'whatsapp', 'twitter', 'telegram', 'discord', 'reddit',
        'pinterest', 'tumblr', 'flickr', 'vimeo', 'dailymotion', 'tiktok', 'weibo',
        
        # Streaming
        'netflix', 'amazonprime', 'hotstar', 'sonyliv', 'voot', 'altbalaji', 'mxplayer',
        'zee5', 'erosnow', 'jiosaavn', 'gaana', 'wynk', 'spotify', 'youtubemusic',
        
        # Banking and Finance
        'hdfcbank', 'icicibank', 'sbi', 'axisbank', 'kotak', 'yesbank', 'paytm', 'phonepe',
        'gpay', 'paypal', 'razorpay', 'billdesk', 'ccavenue', 'instamojo', 'payu',
        
        # Travel
        'makemytrip', 'goibibo', 'yatra', 'cleartrip', 'easemytrip', 'irctc', 'redbus',
        'uber', 'olacabs', 'rapido', 'zoomcar', 'revv',
        
        # Food Delivery
        'zomato', 'swiggy', 'dunzo', 'blinkit', 'zepto', 'bigbasket', 'grofers',
        'dunzodaily', 'milkbasket', 'licious', 'freshmenu', 'faasos', 'box8',
        
        # Cloud Services
        'aws', 'amazonwebservices', 'googlecloud', 'azure', 'ibmcloud', 'oraclecloud',
        'digitalocean', 'linode', 'vultr', 'heroku', 'netlify', 'vercel', 'cloudflare'
    }
    
    # List of fully trusted domains (exact matches)
    TRUSTED_DOMAINS = {
        'google.com', 'gmail.com', 'youtube.com', 'drive.google.com', 'docs.google.com',
        'amazon.in', 'amazon.com', 'flipkart.com', 'myntra.com', 'ajio.com',
        'reliancejio.com', 'jio.com', 'airtel.in', 'airtelxstream.in',
        'facebook.com', 'instagram.com', 'whatsapp.com', 'twitter.com',
        'netflix.com', 'hotstar.com', 'amazonprime.com', 'sonyliv.com',
        'hdfcbank.com', 'icicibank.com', 'onlinesbi.com', 'axisbank.com',
        'paytm.com', 'phonepe.com', 'gpay.com', 'paypal.com',
        'makemytrip.com', 'goibibo.com', 'irctc.co.in', 'redbus.in',
        'zomato.com', 'swiggy.com', 'blinkit.in', 'dunzo.com',
        'aws.amazon.com', 'cloud.google.com', 'azure.microsoft.com'
    }
    
    @staticmethod
    def is_trusted_domain(url):
        """Check if a URL belongs to a trusted domain"""
        try:
            if not url or not isinstance(url, str):
                return False
                
            # Extract domain from URL
            domain = urlparse(url).netloc.lower()
            if not domain and url.startswith(('http://', 'https://')):
                # Handle case where netloc might be empty for malformed URLs
                domain = url.split('//')[-1].split('/')[0].lower()
            
            if not domain:
                return False
                
            # Remove port number if present
            domain = domain.split(':')[0]
            
            # Check against fully trusted domains first (most specific)
            for trusted_domain in DomainAnalyzer.TRUSTED_DOMAINS:
                if domain == trusted_domain or domain.endswith('.' + trusted_domain):
                    return True
            
            # Check for trusted TLDs
            if any(domain.endswith(f'.{tld}') or domain == tld for tld in DomainAnalyzer.TRUSTED_TLDS):
                return True
            
            # Check for trusted organizations in domain parts
            domain_parts = [p for p in domain.split('.') if p and p != 'www']
            
            # Check each part of the domain
            for part in domain_parts:
                if part in DomainAnalyzer.TRUSTED_ORGS:
                    return True
            
            # Check for common patterns in trusted domains
            if len(domain_parts) >= 2:
                # Get main domain (second-level domain)
                main_domain = domain_parts[-2] if domain_parts[-1] in DomainAnalyzer.TRUSTED_TLDS else domain_parts[-1]
                if main_domain in DomainAnalyzer.TRUSTED_ORGS:
                    return True
            
            # Special case for Google domains
            if 'google' in domain or 'gstatic' in domain or 'googleusercontent' in domain:
                return True
                
            return False
            
        except Exception as e:
            print(f"Error in is_trusted_domain for {url}: {str(e)}")
            return False
    
    @staticmethod
    def get_website_tags(url):
        """Get tags describing the website type"""
        tags = []
        domain = urlparse(url).netloc.lower()
        
        # Check for educational institutions
        if any(ext in domain for ext in ['.edu', 'ac.', 'school', 'college', 'university']):
            tags.append('education')
            
        # Check for government sites
        if any(ext in domain for ext in ['.gov', '.nic.', 'gov.']):
            tags.append('government')
            
        # Check for e-commerce
        if any(ext in domain for ext in ['amazon', 'flipkart', 'ebay', 'shop', 'store']):
            tags.append('ecommerce')
            
        # Check for social media
        if any(ext in domain for ext in ['facebook', 'twitter', 'instagram', 'linkedin']):
            tags.append('social')
            
        # Check for news
        if any(ext in domain for ext in ['news', 'times', 'hindu', 'indiatoday']):
            tags.append('news')
            
        return tags if tags else ['general']
    
    @staticmethod
    def analyze_url_content(url):
        """Analyze URL content for potential threats"""
        try:
            # Initialize analysis with default values
            analysis = {
                'suspicious': False,
                'reasons': [],
                'tags': DomainAnalyzer.get_website_tags(url)
            }
            
            # If domain is trusted, mark as not suspicious
            if DomainAnalyzer.is_trusted_domain(url):
                analysis['suspicious'] = False
                analysis['reasons'] = ['Domain is in trusted list']
                analysis['tags'].append('trusted')
                return analysis
            
            # Extract domain for further checks
            domain = urlparse(url).netloc.lower()
            
            # Check for IP address instead of domain
            ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
            if re.match(ip_pattern, domain):
                analysis['suspicious'] = True
                analysis['reasons'].append('Uses IP address instead of domain name')
                
            # Check for URL shortening services
            shorteners = {'bit.ly', 'goo.gl', 'tinyurl', 't.co', 'ow.ly', 'tiny.cc', 'is.gd', 'buff.ly'}
            if any(shortener in domain for shortener in shorteners):
                analysis['suspicious'] = True
                analysis['reasons'].append('Uses URL shortening service')
                
            # Check for HTTPS
            if not url.startswith('https'):
                analysis['suspicious'] = True
                analysis['reasons'].append('Connection not encrypted (no HTTPS)')
                
            # Check for subdomains (too many can be suspicious)
            subdomains = [p for p in domain.split('.') if p]
            if len(subdomains) > 3:  # e.g., sub1.sub2.domain.com
                # Skip this check for known CDNs and cloud providers
                cdn_domains = {'cloudfront', 'akamai', 'cloudflare', 'fastly', 'azureedge', 'googleapis'}
                if not any(cdn in domain for cdn in cdn_domains):
                    analysis['suspicious'] = True
                    analysis['reasons'].append('Suspicious number of subdomains')
            
            # Check for suspicious patterns in URL
            suspicious_patterns = [
                (r'\d{10,}', 'Contains long number sequence'),
                (r'[\w-]+\.(php|exe|dll|bat|cmd|js|vbs|jar|apk|scr|pif|com|vbe|jse|wsf|wsh|msc|msi|msp|scr|hta|cpl|msh|msh1|msh2|mshxml|msh1xml|msh2xml|scf|lnk|inf|reg|docm|dotm|xlsm|xltm|xlam|pptm|potm|ppam|ppsm|sldm)', 'Suspicious file extension'),
                (r'[\w-]+\.(php|exe|dll|bat|cmd)\?', 'Suspicious URL with parameters after file extension')
            ]
            
            for pattern, reason in suspicious_patterns:
                if re.search(pattern, url, re.IGNORECASE):
                    analysis['suspicious'] = True
                    if reason not in analysis['reasons']:
                        analysis['reasons'].append(reason)
            
            return analysis
            
        except Exception as e:
            print(f"Error analyzing URL {url}: {str(e)}")
            return {
                'suspicious': False,
                'reasons': ['Error during URL analysis'],
                'tags': ['error']
            }
