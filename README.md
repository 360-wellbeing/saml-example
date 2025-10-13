# SAML SSO Test Application

This is a simple test tool developed to test SAML-based Single Sign-On (SSO) integrations.

## Setup

### 1. Install Dependencies

```bash
npm install
```

### 2. Generate Certificate

You need to create an SSL certificate to sign and verify SAML responses. You can create a self-signed certificate using the following OpenSSL command:

```bash
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out public.crt -days 3650 -nodes
```

#### Command Parameters:
- `req`: Creates a certificate request
- `-x509`: Creates a self-signed certificate
- `-newkey rsa:2048`: Generates a new private key with 2048-bit RSA encryption
- `-keyout key.pem`: The filename where the private key will be saved
- `-out public.crt`: The filename where the public certificate will be saved
- `-days 3650`: Certificate validity period (3650 days)
- `-nodes`: Saves the private key unencrypted (without password protection)

#### Certificate Information

When you run the command, you will be asked for some information:
```
Country Name (2 letter code) [AU]: TR
State or Province Name (full name) [Some-State]: Istanbul
Locality Name (eg, city) []: Istanbul
Organization Name (eg, company) [Internet Widgits Pty Ltd]: Your Company Name
Organizational Unit Name (eg, section) []: IT
Common Name (e.g. server FQDN or YOUR name) []: localhost
Email Address []: admin@yourcompany.com
```

After running this command, two files will be created in your project directory:
- `key.pem`: Private key
- `public.crt`: Public certificate

⚠️ **Important:** Never share the `key.pem` file and do not add it to version control (git)!

### 3. Run the Application

```bash
npm start
```

The application will run at `http://localhost:3001` by default.

## Usage

After the application is running, you can perform SAML test operations by navigating to `http://localhost:3001` in your browser.

## Security Note

This application is for testing purposes only. Do not use it in production environments and do not test with real user credentials.
