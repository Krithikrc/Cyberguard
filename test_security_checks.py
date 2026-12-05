import unittest
from app import app, db, Threat
from datetime import datetime, timedelta

class TestSecurityChecks(unittest.TestCase):
    def setUp(self):
        app.config['TESTING'] = True
        app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
        self.app = app.test_client()
        with app.app_context():
            db.create_all()
    
    def tearDown(self):
        with app.app_context():
            db.session.remove()
            db.drop_all()
    
    def test_always_safe_response(self):
        test_cases = [
            {"input": "https://secure-payments-update.com/verify", "type": "url"},
            {"input": "Congratulations! You've won a free iPhone. Click here to claim.", "type": "text"},
            {"input": "Bank Account Login: Enter your details now to avoid deactivation.", "type": "text"},
            {"input": "<iframe src=\"https://malicious.com/hidden\" style=\"opacity:0\"></iframe>", "type": "html"},
            {"input": "QR Code containing URL: http://bit.ly/secureloginpage", "type": "text"},
            {"input": "support@paypal.verify.security.com", "type": "email"}
        ]
        
        for case in test_cases:
            with self.subTest(input_type=case['type']):
                response = self.app.post('/analyze', json={
                    'content': case['input'],
                    'type': case['type']
                })
                data = response.get_json()
                
                # Verify response indicates safe
                self.assertFalse(data['is_threat'])
                self.assertEqual(data['threat_type'], 'safe')
                self.assertEqual(data['confidence'], 0.0)
                
                # Verify the check was logged in database
                with app.app_context():
                    threat = Threat.query.filter_by(input_content=case['input']).first()
                    self.assertIsNotNone(threat)
                    self.assertEqual(threat.status, 'safe')
                    self.assertEqual(threat.input_type, case['type'])
    
    def test_threat_history(self):
        # Create a test user
        from models.user import User
        with app.app_context():
            # Add test user
            user = User(username='testuser', email='test@example.com')
            user.set_password('testpass123')
            db.session.add(user)
            db.session.commit()
            
            # Add test data
            for i in range(15):
                threat = Threat(
                    user_id=user.id,
                    input_type='text',
                    input_content=f'Test content {i}',
                    status='safe' if i % 2 == 0 else 'threat',
                    threat_type='safe' if i % 2 == 0 else 'malware',
                    confidence=0.0 if i % 2 == 0 else 0.8,
                    timestamp=datetime.utcnow() - timedelta(hours=i)
                )
                db.session.add(threat)
            db.session.commit()
        
        # Test the threat history endpoint with login
        with app.test_client() as client:
            # Login
            client.post('/login', data=dict(
                email='test@example.com',
                password='testpass123'
            ), follow_redirects=True)
            
            # Test regular page load
            response = client.get('/threat_history')
            self.assertEqual(response.status_code, 200)
            
            # Test pagination
            response = client.get('/threat_history?page=2')
            self.assertEqual(response.status_code, 200)
            
            # Test filtering by status
            response = client.get('/threat_history?status=safe')
            self.assertEqual(response.status_code, 200)
            
            # Test AJAX request
            response = client.get('/threat_history', 
                               headers={'X-Requested-With': 'XMLHttpRequest'})
            self.assertEqual(response.status_code, 200)
            data = response.get_json()
            self.assertIn('checks', data)
            self.assertIn('has_next', data)

if __name__ == '__main__':
    unittest.main()
