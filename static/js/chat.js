document.addEventListener('DOMContentLoaded', function() {
    // Initialize chat
    const chatInput = document.getElementById('chatInput');
    const chatMessages = document.getElementById('chatMessages');
    
    // Predefined FAQ questions and answers
    const faqData = {
        'phishing': {
            'What is phishing?': [
                'Phishing is a fraudulent attempt to obtain sensitive information by disguising as a trustworthy entity.',
                'Common phishing attempts include:',
                '- Email scams',
                '- Fake login pages',
                '- Malicious links',
                'To protect yourself:',
                '- Verify sender identity',
                '- Check for suspicious links',
                '- Use two-factor authentication',
                '- Keep software up to date'
            ],
            'How to avoid phishing?': [
                'To avoid phishing attacks:',
                '- Never click on suspicious links',
                '- Verify email sender',
                '- Check website URLs carefully',
                '- Use security software',
                '- Report suspicious emails'
            ]
        },
        'malware': {
            'What is malware?': [
                'Malware is malicious software designed to harm or exploit any programmable device.',
                'Types of malware include:',
                '- Viruses',
                '- Trojans',
                '- Ransomware',
                '- Spyware',
                'To protect yourself:',
                '- Keep software updated',
                '- Use antivirus software',
                '- Avoid suspicious downloads',
                '- Enable firewall'
            ]
        },
        'security': {
            'How to stay safe online?': [
                'To stay safe online:',
                '- Use strong passwords',
                '- Enable 2FA',
                '- Keep software updated',
                '- Use HTTPS',
                '- Be cautious with downloads',
                '- Regular backups'
            ]
        }
    };

    function sendMessage() {
        const message = chatInput.value.trim();
        if (!message) return;
        
        addMessage(message, 'user');
        chatInput.value = '';
        
        // Check FAQ first
        let foundFaq = false;
        for (const category in faqData) {
            for (const question in faqData[category]) {
                if (message.toLowerCase().includes(question.toLowerCase())) {
                    addMessage(faqData[category][question].join('\n'), 'bot');
                    foundFaq = true;
                    break;
                }
            }
            if (foundFaq) break;
        }

        // If no FAQ match, use AI
        if (!foundFaq) {
            fetch('/chat', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    question: message
                })
            })
            .then(response => response.json())
            .then(data => {
                addMessage(data.answer, 'bot');
            })
            .catch(error => {
                console.error('Error:', error);
                addMessage('Sorry, I encountered an error. Please try again.', 'bot');
            });
        }
    }

    function addMessage(text, type) {
        const messageDiv = document.createElement('div');
        messageDiv.className = `chat-message ${type}-message`;
        messageDiv.textContent = text;
        chatMessages.appendChild(messageDiv);
        chatMessages.scrollTop = chatMessages.scrollHeight;
    }

    // Add event listeners
    chatInput.addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            sendMessage();
        }
    });

    document.getElementById('sendButton').addEventListener('click', sendMessage);
});
