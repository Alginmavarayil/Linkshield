import pytest
from app import app
import json

@pytest.fixture
def client():
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client

def test_syntax_valid(client):
    response = client.post('/api/verify-email', 
                           data=json.dumps({'email': 'test@example.com'}),
                           content_type='application/json')
    data = response.get_json()
    assert response.status_code == 200
    assert data['input'] == 'test@example.com'
    assert 'domain' in data

def test_syntax_invalid(client):
    response = client.post('/api/verify-email', 
                           data=json.dumps({'email': 'invalid-email'}),
                           content_type='application/json')
    data = response.get_json()
    assert response.status_code == 200
    assert data['format_valid'] == False
    assert data['confidence'] == 'Low'

def test_disposable_domain(client):
    # Assuming '10minutemail.com' is in disposable_domains.txt
    response = client.post('/api/verify-email', 
                           data=json.dumps({'email': 'test@10minutemail.com'}),
                           content_type='application/json')
    data = response.get_json()
    assert data['is_disposable'] == True
    assert data['confidence'] == 'Low'

def test_missing_email(client):
    response = client.post('/api/verify-email', 
                           data=json.dumps({}),
                           content_type='application/json')
    assert response.status_code == 400

def test_smtp_probe_logic(client):
    # By default, SMTP probe is disabled unless env var is set (which is likely false in test env)
    # We just check that the field exists and is "Disabled" or a string
    response = client.post('/api/verify-email', 
                           data=json.dumps({'email': 'test@example.com', 'enable_smtp_probe': True}),
                           content_type='application/json')
    data = response.get_json()
    assert 'smtp_result' in data
