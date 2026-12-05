// Debounce function to limit how often a function can be called
function debounce(func, wait, immediate) {
    let timeout;
    return function() {
        const context = this, args = arguments;
        const later = function() {
            timeout = null;
            if (!immediate) func.apply(context, args);
        };
        const callNow = immediate && !timeout;
        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
        if (callNow) func.apply(context, args);
    };
}

// Throttle function to limit function execution rate
function throttle(callback, limit) {
    let waiting = false;
    return function() {
        if (!waiting) {
            callback.apply(this, arguments);
            waiting = true;
            setTimeout(() => {
                waiting = false;
            }, limit);
        }
    };
}

document.addEventListener('DOMContentLoaded', function() {
    // Initialize theme
    const theme = localStorage.getItem('theme') || 'light';
    document.documentElement.setAttribute('data-theme', theme);
    
    // Theme toggle
    const themeToggle = document.createElement('div');
    themeToggle.className = 'theme-toggle';
    themeToggle.innerHTML = theme === 'dark' ? '<i class="fas fa-sun"></i>' : '<i class="fas fa-moon"></i>';
    themeToggle.onclick = toggleTheme;
    document.body.appendChild(themeToggle);

    // Optimize scroll performance
    const scrollElements = document.querySelectorAll('.chat-messages, .table-responsive');
    scrollElements.forEach(element => {
        element.style.willChange = 'scroll-position';
        element.style.backfaceVisibility = 'hidden';
    });

    // Use passive event listeners for better scrolling performance
    const passiveOptions = { passive: true };
    window.addEventListener('scroll', throttle(handleScroll, 100), passiveOptions);
    
    // Initialize any tooltips
    const tooltips = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
    tooltips.map(function(tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl);
    });
});

function handleScroll() {
    // Handle scroll events efficiently
    window.requestAnimationFrame(() => {
        // Any scroll-related updates
    });
}

function toggleTheme() {
    const currentTheme = document.documentElement.getAttribute('data-theme');
    const newTheme = currentTheme === 'light' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', newTheme);
    localStorage.setItem('theme', newTheme);
    
    // Update icon
    const themeToggle = document.querySelector('.theme-toggle');
    themeToggle.innerHTML = newTheme === 'dark' ? '<i class="fas fa-sun"></i>' : '<i class="fas fa-moon"></i>';
}

// Threat Analysis
async function analyzeContent() {
    const inputTypeSelect = document.getElementById('inputType');
    if (inputTypeSelect) {
        inputTypeSelect.addEventListener('change', function() {
            // Prevent any default behavior that might cause scrolling
            const scrollPosition = window.scrollY || document.documentElement.scrollTop;
            
            // Your existing change handler code
            const inputType = this.value;
            document.querySelectorAll('.input-section').forEach(section => {
                section.classList.add('d-none');
            });
            document.getElementById(inputType + 'Input').classList.remove('d-none');
            
            // Restore scroll position
            window.scrollTo(0, scrollPosition);
        });
        
        // Prevent dropdown from closing when clicking inside
        inputTypeSelect.addEventListener('mousedown', function(e) {
            e.stopPropagation();
        });
    }

    const inputType = document.getElementById('inputType').value;
    const content = document.getElementById('contentInput').value;
    
    if (!content) {
        alert('Please enter content to analyze');
        return;
    }
    
    try {
        const response = await fetch('/analyze', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                type: inputType,
                content: content
            })
        });
        
        const data = await response.json();
        displayResult(data);
    } catch (error) {
        console.error('Error:', error);
        alert('Error analyzing content');
    }
}

function displayResult(data) {
    const resultDiv = document.getElementById('result');
    resultDiv.innerHTML = `
        <div class="threat-result ${data.threat_type === 'safe' ? 'threat-safe' : 'threat-danger'}">
            <h5>Analysis Result</h5>
            <p><strong>Threat Type:</strong> ${data.threat_type}</p>
            <p><strong>Details:</strong></p>
            <pre>${JSON.stringify(data.details, null, 2)}</pre>
        </div>
    `;
}

// Optimized chat message sending
const sendMessage = debounce(async function() {
    const input = document.getElementById('chatInput');
    const message = input.value.trim();
    
    if (!message) return;
    
    // Disable input while sending
    input.disabled = true;
    const sendButton = document.querySelector('.chat-form button[type="submit"]');
    if (sendButton) sendButton.disabled = true;
    
    try {
        // Add user message
        await addMessage(message, 'user');
        input.value = '';
        
        // Show typing indicator
        const typingIndicator = document.createElement('div');
        typingIndicator.className = 'typing-indicator';
        typingIndicator.innerHTML = '<span></span><span></span><span></span>';
        const messagesContainer = document.getElementById('chatMessages');
        messagesContainer.appendChild(typingIndicator);
        messagesContainer.scrollTop = messagesContainer.scrollHeight;
        
        // Send request to server
        const response = await fetch('/chat', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                question: message
            })
        });
        
        // Remove typing indicator
        if (typingIndicator.parentNode) {
            typingIndicator.remove();
        }
        
        // Add bot response
        const data = await response.json();
        await addMessage(data.answer, 'bot');
    } catch (error) {
        console.error('Error:', error);
        await addMessage('Sorry, I encountered an error. Please try again.', 'bot');
    } finally {
        // Re-enable input
        input.disabled = false;
        if (sendButton) sendButton.disabled = false;
        input.focus();
    }
}, 300); // Debounce to prevent rapid clicks

// Optimized message addition with animation
async function addMessage(text, type) {
    return new Promise((resolve) => {
        requestAnimationFrame(() => {
            const messagesDiv = document.getElementById('chatMessages');
            const messageDiv = document.createElement('div');
            messageDiv.className = `chat-message message-${type} animate__animated animate__fadeIn`;
            
            // Sanitize text to prevent XSS
            const sanitizedText = document.createTextNode(text);
            messageDiv.appendChild(sanitizedText);
            
            // Add to DOM
            messagesDiv.appendChild(messageDiv);
            
            // Smooth scroll to bottom
            messagesDiv.scrollTo({
                top: messagesDiv.scrollHeight,
                behavior: 'smooth'
            });
            
            // Resolve when animation is complete
            messageDiv.addEventListener('animationend', () => {
                resolve();
            }, { once: true });
        });
    });
}

// Profile Editing
function toggleEdit(fieldId) {
    const field = document.getElementById(fieldId);
    const editIcon = field.querySelector('.edit-icon');
    const input = field.querySelector('.edit-input');
    
    if (input.style.display === 'none') {
        input.style.display = 'block';
        editIcon.innerHTML = '<i class="fas fa-check"></i>';
    } else {
        input.style.display = 'none';
        editIcon.innerHTML = '<i class="fas fa-pencil-alt"></i>';
        saveField(fieldId);
    }
}

async function saveField(fieldId) {
    const field = document.getElementById(fieldId);
    const input = field.querySelector('.edit-input');
    const value = input.value.trim();
    
    try {
        const response = await fetch('/profile', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                field: fieldId,
                value: value
            })
        });
        
        const data = await response.json();
        if (data.success) {
            field.querySelector('.field-value').textContent = value;
        } else {
            alert('Error saving changes');
        }
    } catch (error) {
        console.error('Error:', error);
        alert('Error saving changes');
    }
}
