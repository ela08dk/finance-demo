import unittest
from unittest.mock import patch, mock_open, MagicMock

import requests

from frontend import create_app


class TestFrontendSignup(unittest.TestCase):

    def setUp(self):
        env = {
            'VERSION': '1',
            'ENABLE_TRACING': 'false',
            'PUB_KEY_PATH': '1',
            'LOCAL_ROUTING_NUM': '883745000',
            'TRANSACTIONS_API_ADDR': 'ledgerwriter:8080',
            'BALANCES_API_ADDR': 'balancereader:8080',
            'HISTORY_API_ADDR': 'transactionhistory:8080',
            'CONTACTS_API_ADDR': 'contacts:8080',
            'USERSERVICE_API_ADDR': 'userservice:8080',
            'SCHEME': 'http',
        }
        with patch('frontend.open', mock_open(read_data='public-key')):
            with patch('os.environ', env):
                with patch('frontend.requests.get') as mock_get:
                    metadata_response = MagicMock()
                    metadata_response.ok = False
                    mock_get.return_value = metadata_response
                    self.flask_app = create_app()
                    self.flask_app.config['TESTING'] = True
                    self.test_app = self.flask_app.test_client()

        self.signup_form = {
            'username': 'new_user',
            'password': 'password123',
            'password-repeat': 'password123',
            'firstname': 'New',
            'lastname': 'User',
            'birthday': '1990-01-01',
            'timezone': '-5',
            'address': '123 Nth Avenue, New York City',
            'state': 'NY',
            'zip': '10004',
            'ssn': '111-22-3333',
        }

    @patch('frontend.decode_token')
    @patch('frontend.requests.post')
    def test_signup_local_only_provisions_user_and_logs_in(self, mock_post, mock_decode_token):
        user_create_response = MagicMock(status_code=201)
        login_response = MagicMock(status_code=200)
        login_response.json.return_value = {'token': 'jwt-token'}
        mock_post.side_effect = [user_create_response, login_response]
        mock_decode_token.return_value = {'exp': 10, 'iat': 1}

        response = self.test_app.post('/signup', data=self.signup_form)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers['Location'], 'http://localhost/home')
        self.assertEqual(mock_post.call_count, 2)
        first_call = mock_post.call_args_list[0]
        self.assertEqual(first_call.kwargs['url'], 'http://userservice:8080/users')
        self.assertEqual(first_call.kwargs['data']['username'], self.signup_form['username'])

    @patch('frontend.decode_token')
    @patch('frontend.requests.post')
    def test_signup_auth0_enabled_creates_auth0_user_before_local_provisioning(
            self, mock_post, mock_decode_token):
        self.flask_app.config['AUTH0_SIGNUP_ENABLED'] = True
        self.flask_app.config['AUTH0_SIGNUP_URI'] = 'https://tenant.auth0.com/dbconnections/signup'
        self.flask_app.config['AUTH0_CLIENT_ID'] = 'client-id'
        self.flask_app.config['AUTH0_CONNECTION'] = 'Username-Password-Authentication'
        self.flask_app.config['AUTH0_EMAIL_DOMAIN'] = 'example.com'

        auth0_response = MagicMock(status_code=200)
        local_user_create_response = MagicMock(status_code=201)
        login_response = MagicMock(status_code=200)
        login_response.json.return_value = {'token': 'jwt-token'}
        mock_post.side_effect = [auth0_response, local_user_create_response, login_response]
        mock_decode_token.return_value = {'exp': 10, 'iat': 1}

        response = self.test_app.post('/signup', data=self.signup_form)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(mock_post.call_count, 3)

        auth0_call = mock_post.call_args_list[0]
        self.assertEqual(auth0_call.kwargs['url'], 'https://tenant.auth0.com/dbconnections/signup')
        self.assertEqual(auth0_call.kwargs['headers']['Content-Type'], 'application/json')
        self.assertEqual(auth0_call.kwargs['json']['client_id'], 'client-id')
        self.assertEqual(auth0_call.kwargs['json']['connection'],
                         'Username-Password-Authentication')
        self.assertEqual(auth0_call.kwargs['json']['username'], self.signup_form['username'])
        self.assertEqual(auth0_call.kwargs['json']['email'], 'new_user@example.com')

        local_call = mock_post.call_args_list[1]
        self.assertEqual(local_call.kwargs['url'], 'http://userservice:8080/users')

    @patch('frontend.requests.post')
    def test_signup_auth0_failure_redirects_to_login_error(self, mock_post):
        self.flask_app.config['AUTH0_SIGNUP_ENABLED'] = True
        self.flask_app.config['AUTH0_SIGNUP_URI'] = 'https://tenant.auth0.com/dbconnections/signup'
        self.flask_app.config['AUTH0_CLIENT_ID'] = 'client-id'
        self.flask_app.config['AUTH0_CONNECTION'] = 'Username-Password-Authentication'

        auth0_response = MagicMock(status_code=409, text='user already exists')
        auth0_response.raise_for_status.side_effect = requests.exceptions.HTTPError('conflict')
        mock_post.side_effect = [auth0_response]

        response = self.test_app.post('/signup', data=self.signup_form)

        self.assertEqual(response.status_code, 302)
        self.assertIn('Error:%20Account%20creation%20failed', response.headers['Location'])
        self.assertEqual(mock_post.call_count, 1)


if __name__ == '__main__':
    unittest.main()
